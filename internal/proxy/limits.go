package proxy

import (
	"bytes"
	"context"
	"hash/maphash"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"openwaf/internal/breaker"
	"openwaf/internal/clients"
	"openwaf/internal/decoy"
	"openwaf/internal/events"
	"openwaf/internal/features"
	"openwaf/internal/limits"
	"openwaf/internal/policy"
	"openwaf/internal/request"
)

// seed makes the numbers that stand for accounts and items. They never leave
// the memory.
var seed = maphash.MakeSeed()

func number(parts ...string) uint64 {
	var h maphash.Hash
	h.SetSeed(seed)
	for _, s := range parts {
		h.WriteString(s)
		h.WriteByte(0)
	}
	return max(1, h.Sum64())
}

type signIn struct {
	limits.Try
	basic   bool
	foreign bool
}

var reScript = regexp.MustCompile(`\.(php[0-9]?|phtml|aspx?|ashx|jspx?|cgi|pl|cfm|do|action)$`)

// pageOf is the page an address leads to, however it is written: many servers
// run /login.php for /login.php/anything too.
func pageOf(at request.Place) string {
	for i, end := 0, 0; end < len(at.Route); i++ {
		next := strings.IndexByte(at.Route[end+1:], '/')
		if next < 0 {
			break
		}
		if end += next + 1; reScript.MatchString(at.Route[:end]) {
			return at.Route[:end]
		}
	}
	return at.Route
}

// attempt recognises a sign-in: a request with a password in it. Two that are
// the same are for a new account, but not on a page where people sign in.
func (p *Proxy) attempt(r *http.Request, in *request.Parsed) (s signIn, ok bool) {
	var passwords, names []string
	for _, f := range in.Fields {
		if f.Value == "" || (f.Loc != "form" && f.Loc != "json" && f.Loc != "query") {
			continue
		}
		if features.PasswordName(f.Name) {
			passwords = append(passwords, f.Value)
		} else if n := features.AccountName(f.Name, f.Value); n > 0 && len(f.Value) <= 200 && len(names) < 8 {
			names = append(names, strings.ToLower(strings.TrimSpace(f.Value)))
		}
	}
	s.Page = method(r.Method) + " " + pageOf(in.Others[0])
	switch user, pass, basic := r.BasicAuth(); {
	case len(passwords) == 1:
	case len(passwords) > 1:
		if len(slices.Compact(slices.Sorted(slices.Values(passwords)))) == 1 && !p.logins.Known(s.Page) {
			return s, false
		}
	case basic && pass != "":
		s.Page, s.basic, names, passwords = "Basic", true, []string{strings.ToLower(user)}, []string{pass}
	default:
		return s, false
	}
	for _, name := range names {
		if name != "" {
			s.Accounts = append(s.Accounts, number("account", name))
		}
	}
	s.Secret = number(append([]string{"secret", strings.Join(names, "\x00")}, passwords...)...)
	return s, true
}

// elsewhere is what an address is counted under when another website may have
// sent the request. Its visitors can't be blamed for that, but it can't be a way
// around the limits either.
const elsewhere = "x|"

// maySignIn holds back those who seem to be guessing passwords.
func (p *Proxy) maySignIn(c *call, r *http.Request, in *request.Parsed) *refusal {
	if !p.cfg.Limits || c.trusted {
		return nil
	}
	s, ok := p.attempt(r, in)
	if !ok {
		return nil
	}
	s.Regular, s.Who, s.Addr, s.Net = c.ev.Est, c.id.Addr, c.id.Addr, c.id.Net
	if s.Regular && c.id.Kind == "cookie" { // with Basic authentication every guess would be someone else
		s.Who = c.id.Key
	}
	if s.foreign = decoy.Foreign(r); s.foreign {
		s.Regular, s.Who, s.Addr, s.Net = false, elsewhere+c.id.Addr, elsewhere+c.id.Addr, elsewhere+c.id.Net
	}
	why := p.logins.Ask(s.Try, c.now)
	if why == "" {
		c.signIn = &s
		return nil
	}
	c.ev.Reasons = append(c.ev.Reasons, why)
	wait := time.Minute
	if why == limits.Crowded || why == limits.Parallel {
		wait = 10 * time.Second
	}
	return &refusal{"limit", http.StatusTooManyRequests, c.now.Add(wait)}
}

// judged passes on how a sign-in went, once.
func (p *Proxy) judged(c *call, how limits.Outcome) {
	s := c.signIn
	if s == nil {
		return
	}
	c.signIn = nil
	if p.logins.Done(s.Try, how, p.now()) && !s.foreign {
		if !c.recorded {
			c.ev.Reasons = append(c.ev.Reasons, limits.Stuffing)
		}
		p.tracker.Charge(c.id, clients.Evidence{Kind: limits.Stuffing, Points: 10, Cap: 4}, p.now())
	}
}

var (
	reSignIn   = regexp.MustCompile(`(?i)(log|sign)[-_]?(in|on)\b|\bauth(enticate)?\b|\bsession/new\b|inloggen|anmelden|connexion`)
	reNextStep = regexp.MustCompile(`(?i)2fa|mfa|otp|two|factor|verif|challenge|confirm|code|success|done|complete|welcome|consent|callback|select|continue`)
	reError    = regexp.MustCompile(`(?i)\b(error|err|fail(ed|ure)?|invalid|denied|incorrect|wrong)\b`)
)

// signedIn works out from the app's answer whether a sign-in succeeded. When in
// doubt it says nothing.
func (p *Proxy) signedIn(c *call, res *http.Response) {
	if c.signIn == nil {
		return
	}
	to, _ := url.Parse(res.Header.Get("Location"))
	if to == nil {
		to = &url.URL{}
	}
	kind, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	failed, known := p.cfg.LoginFailed(res.StatusCode, to.Path)
	switch status := res.StatusCode; {
	case status == 401 || (!c.signIn.basic && slices.Contains([]int{400, 403, 422}, status)):
		p.judged(c, limits.Denied)
	case c.signIn.basic && status < 500:
		p.judged(c, limits.Worked)
	case status >= 400:
		p.judged(c, limits.Unknown)
	case known && failed:
		p.judged(c, limits.Denied)
	case known:
		p.judged(c, limits.Worked)
	case status >= 300:
		back := reSignIn.MatchString(to.Path) && !reNextStep.MatchString(to.Path)
		switch {
		case reError.MatchString(to.RawQuery):
			p.judged(c, limits.Denied)
		case to.Host != "" && !strings.EqualFold(to.Host, res.Request.Host): // on to where they came from
			p.judged(c, limits.Worked)
		case back:
			p.judged(c, limits.Denied)
		case to.Path == res.Request.URL.Path: // a form that is on every page, perhaps
			p.judged(c, limits.SamePage)
		default:
			p.judged(c, limits.Worked)
		}
	case kind == "text/html" && res.Header.Get("Content-Encoding") == "":
		res.Body = &formSeeker{ReadCloser: res.Body, done: func(found, whole bool) {
			switch {
			case found:
				p.judged(c, limits.Asked)
			case whole:
				p.judged(c, limits.Worked)
			}
		}}
	case kind == "text/html":
		p.judged(c, limits.Unknown)
	default:
		p.judged(c, limits.Worked)
	}
}

// opening is something a visitor asks to see.
type opening struct {
	who     limits.Visitor
	page    string // "" if there is only one of it
	limit   string // under which name the policy limits that
	item    uint64
	counted bool
	asset   bool // something that a page loads by itself
	foreign bool // sent by another website, without the visitor asking
}

var (
	assets  = []string{"image", "style", "script", "font", "audio", "video", "track", "manifest", "worker", "serviceworker", "sharedworker"}
	reAsset = regexp.MustCompile(`(?i)\.(png|jpe?g|gif|webp|avif|svg|ico|bmp|css|m?js|map|woff2?|ttf|otf|eot|mp[34]|webm|ogg|wasm|webmanifest)$`)
	// Parameters that only make an address new, or say how to show it.
	noItems = []string{"_", "t", "ts", "time", "timestamp", "cb", "cachebuster", "nocache", "rand", "random", "r", "v", "ver", "version", "w", "h", "width", "height", "size", "limit", "per_page", "perpage", "pagesize", "count", "x", "y", "zoom", "z", "lat", "lng", "lon"}
	reClock = regexp.MustCompile(`^1[0-9]{9}([0-9]{3})?$`) // seconds or milliseconds
)

// mayOpen holds back those who have opened far more different things than anyone
// normally does.
func (p *Proxy) mayOpen(c *call, r *http.Request, in *request.Parsed) *refusal {
	if !p.cfg.Limits || c.trusted || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		return nil
	}
	at := in.Others[0] // however it is written
	short := pageOf(at)
	page, parts := c.pol.Page(short), []string{at.Route}
	for _, v := range at.Vars {
		parts = append(parts, v.Value)
	}
	many := strings.Contains(page, "{") || short != at.Route
	for i, f := range in.Fields {
		if f.Loc != "query" || f.Value == "" || slices.Contains(noItems, f.Loose) || reClock.MatchString(f.Value) {
			continue
		}
		kind := c.values[i].F.Type
		if kind == features.Int || kind == features.UUID || kind == features.Token || features.ItemName(f.Loose) {
			many = true
			parts = append(parts, f.Loose, f.Value)
		}
	}
	h := r.Header
	o := &opening{item: number(parts...), limit: page}
	o.asset = slices.Contains(assets, h.Get("Sec-Fetch-Dest")) || strings.HasPrefix(h.Get("Accept"), "image/") || reAsset.MatchString(r.URL.Path)
	o.who = limits.Visitor{Key: c.id.Addr, Addr: c.id.Addr, Regular: c.ev.Est}
	if c.id.Kind == "cookie" {
		o.who.Key, o.who.Cookie = c.id.Key, true
	}
	if o.foreign = decoy.Foreign(r) && !decoy.Clicked(r); o.foreign {
		o.who = limits.Visitor{Key: elsewhere + c.id.Addr, Addr: elsewhere + c.id.Addr}
	}
	c.opening = o
	if !many {
		return nil
	}
	o.page = page
	l, ok := c.pol.Items[page]
	if !ok {
		l, ok = c.pol.Items[policy.Other]
		o.limit = policy.Other
	}
	if o.asset { // the answer has to show that it is one
		return nil
	}
	o.counted = true
	who := o.who
	who.Alone = l.Own[who.Key] > 0
	n, taken := p.items.Take(who, o.limit, o.item, c.now, func(n limits.Count) bool {
		over, _ := limits.Over(l, who, n)
		return ok && over
	})
	if ok && !p.tooMany(c, o.limit, n, taken, r) {
		if !taken {
			p.items.Add(who, o.limit, o.item, c.now)
		}
		return nil
	}
	if taken {
		return nil
	}
	c.opening = nil
	c.ev.Items = append(c.ev.Items, tally(who, o.limit, n))
	return &refusal{"limit", http.StatusTooManyRequests, c.now.Add(n.Wait)}
}

func tally(v limits.Visitor, page string, n limits.Count) events.Items {
	switch {
	case v.Alone, v.Cookie && v.Regular:
		return events.Items{Page: page, N: n.Own}
	case v.Cookie:
		return events.Items{Page: page, N: n.Own, All: n.All}
	}
	return events.Items{Page: page, N: n.All}
}

// tooMany compares a count with what is normal, and charges whoever goes on
// after that.
func (p *Proxy) tooMany(c *call, name string, n limits.Count, taken bool, r *http.Request) bool {
	l, o := c.pol.Items[name], c.opening
	who := o.who
	who.Alone = l.Own[who.Key] > 0
	rule := breaker.Items + name
	if c.ev.Est && !o.foreign {
		p.breaker.Seen(rule, c.id.Key, c.now)
		if tally(who, name, n).N > max(l.Max, l.Own[who.Key]) {
			p.breaker.Refused(rule, l.Rev, rule, c.id.Key, c.id.Net, c.now)
		}
	}
	over, upTo := limits.Over(l, who, n)
	if !n.New || !over || p.breaker.Open(rule, l.Rev) || p.breaker.Releasing(c.now) || p.searchEngine(c, r.UserAgent()) {
		return false
	}
	kind := "items:" + name
	c.ev.Reasons = append(c.ev.Reasons, kind)
	if !o.foreign && p.items.Offence(who, name, o.item, c.now) {
		p.tracker.Charge(c.id, clients.Evidence{Kind: kind, Points: 5, Cap: upTo}, c.now)
		c.ev.After = p.standing(c).Stage
	}
	return true
}

// opened counts what the app has shown, and what it wouldn't.
func (p *Proxy) opened(c *call, res *http.Response) {
	o := c.opening
	if o == nil || c.trap != "" || (c.bait != "" && len(c.ev.Reasons) > 0) {
		return
	}
	status := res.StatusCode
	shown := o.page != "" && (status == http.StatusNotModified || (status/100 == 2 && !asset(res.Header.Get("Content-Type"))))
	who := o.who
	if o.page != "" {
		who.Alone = c.pol.Items[o.limit].Own[who.Key] > 0
		switch {
		case !shown && o.counted:
			p.items.Drop(who, o.limit, o.item, c.now)
		case shown && !o.counted:
			p.items.Add(who, o.limit, o.item, c.now)
		}
	}
	switch {
	case shown:
		n := p.items.Look(who, o.limit, o.item, c.now)
		c.ev.Items = append(c.ev.Items, tally(who, o.limit, n))
		if o.limit != o.page { // for the page to get a limit of its own one day
			who.Alone = false
			n := p.items.Add(who, o.page, o.item, c.now)
			c.ev.Items = append(c.ev.Items, tally(who, o.page, n))
		}
	case !o.asset && (status == 401 || status == 403 || status == 404 || status == 410):
		who.Alone = c.pol.Items[policy.Missing].Own[who.Key] > 0
		n := p.items.Add(who, policy.Missing, o.item, c.now)
		c.ev.Items = append(c.ev.Items, tally(who, policy.Missing, n))
		if _, ok := c.pol.Items[policy.Missing]; ok {
			p.tooMany(c, policy.Missing, n, true, res.Request)
		}
	}
}

func asset(contentType string) bool {
	kind, _, _ := mime.ParseMediaType(contentType)
	group, _, _ := strings.Cut(kind, "/")
	return group == "image" || group == "font" || group == "audio" || group == "video" || kind == "text/css" || strings.HasSuffix(kind, "javascript") || kind == "application/wasm" || strings.HasSuffix(kind, "manifest+json")
}

// crawlers remembers which addresses are those of a search engine.
type crawlers struct {
	sync.Mutex
	known map[string]crawler
}

type crawler struct {
	real  bool
	until time.Time
}

// searchEngine reports whether a request comes from a search engine, which
// opens everything there is. Until the claim has been checked it is believed.
func (p *Proxy) searchEngine(c *call, userAgent string) bool {
	domains := decoy.CrawlerDomains(userAgent)
	if domains == nil {
		return false
	}
	k := &p.crawlers
	k.Lock()
	defer k.Unlock()
	if x, ok := k.known[c.id.Addr]; ok && c.now.Before(x.until) {
		return x.real
	}
	select {
	case p.lookups <- struct{}{}:
	default:
		return true
	}
	if k.known == nil || len(k.known) > 10_000 {
		k.known = map[string]crawler{}
	}
	k.known[c.id.Addr] = crawler{real: true, until: c.now.Add(time.Minute)}
	id, now := c.id, c.now
	p.pending.Add(1)
	go func() {
		defer func() { <-p.lookups; p.pending.Add(-1) }()
		ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		real := decoy.VerifyCrawler(ctx, p.dns, id.IP.String(), domains)
		k.Lock()
		defer k.Unlock()
		k.known[id.Addr] = crawler{real: real, until: now.Add(24 * time.Hour)}
	}()
	return true
}

var reAsks = regexp.MustCompile(`(?i)type\s*=\s*["']?password`)

const askBytes = 512 << 10 // how much of a page is searched

// formSeeker looks for a password field in a page while it passes.
type formSeeker struct {
	io.ReadCloser
	tail  []byte
	read  int
	ended bool
	done  func(found, whole bool)
}

func (f *formSeeker) Read(b []byte) (int, error) {
	n, err := f.ReadCloser.Read(b)
	if f.ended {
		return n, err
	}
	f.read += n
	f.tail = append(f.tail, b[:n]...)
	found := reAsks.Match(f.tail)
	if found || err != nil || f.read > askBytes {
		f.ended = true
		f.done(found, err == io.EOF)
		f.tail = nil
	} else if len(f.tail) > 40 {
		f.tail = bytes.Clone(f.tail[len(f.tail)-40:])
	}
	return n, err
}
