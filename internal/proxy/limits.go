package proxy

import (
	"bytes"
	"context"
	"hash/maphash"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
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
	basic bool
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

// attempts recognises sign-ins: a request with a password in it, and one with
// Basic authentication. Two passwords that are the same are for a new account,
// but not on a page where people sign in.
func (p *Proxy) attempts(r *http.Request, in *request.Parsed) (out []signIn, hidden bool) {
	var passwords []string
	var names []limits.Name
	for _, f := range in.Fields {
		if f.Value == "" || (f.Loc != "form" && f.Loc != "json" && f.Loc != "query") {
			continue
		}
		rank := 0
		for _, name := range []string{f.Name, f.Loose} { // Loose is how apps read odd spellings
			if features.PasswordName(name) {
				rank = -1
				break
			}
			if n := features.AccountName(name, f.Value); n > 0 && (rank == 0 || n < rank) {
				rank = n
			}
		}
		if rank < 0 {
			passwords = append(passwords, f.Value)
		} else if v := strings.ToLower(strings.TrimSpace(f.Value)); rank > 0 && v != "" && len(f.Value) <= 200 && len(names) < 32 {
			names = append(names, limits.Name{Field: f.Loose, Rank: rank, Value: number("account", v)})
		}
	}
	page := method(r.Method) + " " + pageOf(in.Others[0])
	for _, odd := range []string{"too_many_fields", "encoded_body", "oversize", "unread_body"} {
		if r.Method != http.MethodGet && slices.Contains(in.Ambiguities, odd) && p.logins.Known(page) {
			return nil, true
		}
	}
	if n := len(slices.Compact(slices.Sorted(slices.Values(passwords)))); n > 1 || len(passwords) == 1 || (n == 1 && p.logins.Known(page)) {
		out = append(out, signIn{Try: limits.Try{Page: page, Named: reSignIn.MatchString(path.Base(page)), Names: names, Password: number(append([]string{"password"}, passwords...)...)}})
	}
	if user, pass, ok := r.BasicAuth(); ok && pass != "" {
		out = append(out, signIn{Try: limits.Try{Page: "Basic", Names: []limits.Name{{Field: "user", Rank: 1, Value: number("account", strings.ToLower(user))}}, Password: number("password", pass)}, basic: true})
	}
	return out, false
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
	all, hidden := p.attempts(r, in)
	if hidden {
		c.ev.Reasons = append(c.ev.Reasons, limits.Hidden)
		return &refusal{"limit", http.StatusTooManyRequests, c.now.Add(time.Minute)}
	}
	for _, s := range all {
		s.Regular, s.Who, s.Addr, s.Net = c.ev.Est, c.id.Addr, c.id.Addr, c.id.Net
		if s.Regular && c.id.Kind == "cookie" { // with Basic authentication every guess would be someone else
			s.Who = c.id.Key
		}
		if s.Foreign = decoy.CrossSite(r); s.Foreign {
			s.Regular, s.Who, s.Addr, s.Net = false, elsewhere+c.id.Addr, elsewhere+c.id.Addr, elsewhere+c.id.Net
		}
		why := p.logins.Ask(s.Try, c.now)
		if why == "" {
			c.signIns = append(c.signIns, s)
			continue
		}
		c.ev.Reasons = append(c.ev.Reasons, why)
		wait := time.Minute
		if why == limits.Crowded || why == limits.Parallel {
			wait = 10 * time.Second
		}
		return &refusal{"limit", http.StatusTooManyRequests, c.now.Add(wait)}
	}
	return nil
}

// judged passes on how the sign-ins ended that nothing has been said about yet.
func (p *Proxy) judged(c *call, how limits.Outcome) {
	for _, s := range c.signIns {
		p.judge1(c, s, how)
	}
	c.signIns = nil
}

func (p *Proxy) judge1(c *call, s signIn, how limits.Outcome) {
	if p.logins.Done(s.Try, how, p.now()) && !s.Foreign {
		if !c.recorded {
			c.ev.Reasons = append(c.ev.Reasons, limits.Stuffing)
		}
		p.tracker.Charge(c.id, clients.Evidence{Kind: limits.Stuffing, Points: 10, Cap: 4}, p.now())
	}
}

var (
	// The last part of an address where people sign in.
	reSignIn = regexp.MustCompile(`(?i)^(\w+[-_.])?(log|sign)[-_]?(in|on)([-_](form|page|error|failed))?(\.\w+)?$|^inloggen$|^anmelden$|^connexion$`)
	reError  = regexp.MustCompile(`(?i)\b(error|err|fail(ed|ure)?|invalid|denied|incorrect|wrong)\b`)
)

// signedIn works out from the app's answer whether a sign-in succeeded. When in
// doubt it says nothing.
func (p *Proxy) signedIn(c *call, res *http.Response) {
	c.signIns = slices.DeleteFunc(c.signIns, func(s signIn) bool {
		if !s.basic {
			return false
		}
		how := limits.Worked
		switch {
		case res.StatusCode == http.StatusUnauthorized:
			how = limits.Denied
		case res.StatusCode >= 500 || len(c.signIns) > 1 && res.StatusCode >= 400: // it may be about the other one
			how = limits.Unknown
		}
		p.judge1(c, s, how)
		return true
	})
	if len(c.signIns) == 0 {
		return
	}
	to, _ := url.Parse(res.Header.Get("Location"))
	if to == nil {
		to = &url.URL{}
	}
	kind, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	failed, known := p.cfg.LoginFailed(res.StatusCode, to.Path)
	switch status := res.StatusCode; {
	case slices.Contains([]int{400, 401, 403, 422}, status):
		p.judged(c, limits.Denied)
	case status >= 400:
		p.judged(c, limits.Unknown)
	case known && failed:
		p.judged(c, limits.Denied)
	case known:
		p.judged(c, limits.Worked)
	case status >= 300:
		back := reSignIn.MatchString(path.Base(to.Path))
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
	// What adverts, mail and counters add to a link. It differs for every visitor.
	reTracking = regexp.MustCompile(`clid$|^(utm|mc|_hs|_ga|mtm|pk|wt|s_kwcid)`)
	assets     = []string{"image", "style", "script", "font", "audio", "video", "track", "manifest", "worker", "serviceworker", "sharedworker"}
	reAsset    = regexp.MustCompile(`(?i)\.(png|jpe?g|gif|webp|avif|svg|ico|bmp|css|m?js|map|woff2?|ttf|otf|eot|mp[34]|webm|ogg|wasm|webmanifest)$`)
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
		if f.Loc != "query" || f.Value == "" || slices.Contains(noItems, f.Loose) || reClock.MatchString(f.Value) || reTracking.MatchString(f.Loose) {
			continue
		}
		kind := c.values[i].F.Type
		if kind == features.Token && len(f.Value) >= 20 && !features.ItemName(f.Loose) {
			continue // a key of some kind, not the number of a thing
		}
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
	if o.foreign = decoy.CrossSite(r) && !decoy.Clicked(r); o.foreign {
		o.who = limits.Visitor{Key: elsewhere + c.id.Addr, Addr: elsewhere + c.id.Addr}
	}
	c.opening = o
	p.items.Came(o.who, c.now)
	if no := p.guessing(c, r); no != nil {
		return no
	}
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
	who := o.who
	who.Alone = l.Own[who.Key] > 0
	n, taken := p.items.Take(who, o.limit, o.item, c.now, func(n limits.Count) bool {
		over, _ := limits.Over(l, who, n)
		return ok && over
	})
	o.counted = taken && n.New
	if ok && !p.tooMany(c, o.limit, n, taken, r) {
		if !taken {
			p.items.Add(who, o.limit, o.item, c.now)
			o.counted = true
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
	if p.breaker.Open(rule, l.Rev) {
		l.Max *= limits.Paused // the app has changed, but this can't be a way to get everything
	}
	over, upTo := limits.Over(l, who, n)
	if !n.New || !over || p.breaker.Releasing(c.now) || p.searchEngine(c, r.UserAgent()) {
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

// guessing holds up requests for addresses that aren't there when nobody can be
// blamed for them: another website may have sent them, or a page looks for its
// pictures.
func (p *Proxy) guessing(c *call, r *http.Request) *refusal {
	l, ok := c.pol.Items[policy.Missing]
	o := c.opening
	if !ok || (!o.foreign && !o.asset) {
		return nil
	}
	who, times := o.nobody()
	n := p.items.Look(who, policy.Missing, o.item, c.now)
	if !n.New || n.All <= times*l.Max {
		return nil
	}
	c.ev.Reasons = append(c.ev.Reasons, "items:"+policy.Missing)
	c.opening = nil
	return &refusal{"limit", http.StatusTooManyRequests, c.now.Add(n.Wait)}
}

// nobody is what an address counts under for requests that nobody is to blame
// for, and how many times the usual limit there is for those.
func (o *opening) nobody() (limits.Visitor, int) {
	if o.foreign {
		return o.who, 1
	}
	at := "i|" + o.who.Addr
	return limits.Visitor{Key: at, Addr: at}, 10
}

// holdUp puts a refusal in the place of what the app has answered.
func (p *Proxy) holdUp(c *call, res *http.Response) {
	rec := httptest.NewRecorder()
	refuse(rec, res.Request, c, &refusal{"limit", http.StatusTooManyRequests, c.now.Add(half)})
	res.Body.Close()
	no := rec.Result()
	res.StatusCode, res.Status, res.Header, res.Body = no.StatusCode, no.Status, no.Header, no.Body
	res.ContentLength, res.TransferEncoding, res.Trailer = int64(rec.Body.Len()), nil, nil
	res.Header.Set("Content-Length", strconv.Itoa(rec.Body.Len()))
}

const half = 30 * time.Minute

// opened counts what the app has shown, and what it wouldn't. It returns true if
// the visitor shouldn't get to see it after all: they said it was a picture.
func (p *Proxy) opened(c *call, res *http.Response) (hold bool) {
	o := c.opening
	if o == nil || c.trap != "" || (c.bait != "" && len(c.ev.Reasons) > 0) {
		return false
	}
	status := res.StatusCode
	shown := o.page != "" && (status == http.StatusNotModified || (status/100 == 2 && !asset(res.Header.Get("Content-Type"))))
	who := o.who
	if o.page != "" {
		who.Alone = c.pol.Items[o.limit].Own[who.Key] > 0
		switch {
		case !shown && o.counted:
			p.items.Drop(who, o.limit, o.item, c.now)
		case shown && o.asset:
			l, ok := c.pol.Items[o.limit]
			n, taken := p.items.Take(who, o.limit, o.item, c.now, func(n limits.Count) bool {
				over, _ := limits.Over(l, who, n)
				return ok && over
			})
			if !taken && p.tooMany(c, o.limit, n, false, res.Request) {
				c.ev.Items = append(c.ev.Items, tally(who, o.limit, n))
				return true
			}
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
	case status == 401 && res.Header.Get("Www-Authenticate") != "" && res.Request.Header.Get("Authorization") == "":
		// Programs wait for this before they send the password.
	case o.asset && !o.foreign && status >= 400 && status < 500:
		who, _ := o.nobody()
		p.items.Add(who, policy.Missing, o.item, c.now)
	case status == 401 || status == 403 || status == 404 || status == 410:
		who.Alone = c.pol.Items[policy.Missing].Own[who.Key] > 0
		n := p.items.Add(who, policy.Missing, o.item, c.now)
		c.ev.Items = append(c.ev.Items, tally(who, policy.Missing, n))
		if _, ok := c.pol.Items[policy.Missing]; ok {
			p.tooMany(c, policy.Missing, n, true, res.Request)
		}
	}
	return false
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
	real   bool
	until  time.Time
	failed int // times in a row that DNS didn't answer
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
	x, ok := k.known[c.id.Addr]
	if ok && c.now.Before(x.until) {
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
	k.known[c.id.Addr] = crawler{real: true, until: c.now.Add(time.Minute), failed: x.failed}
	id, now := c.id, c.now
	p.pending.Add(1)
	go func() {
		defer func() { <-p.lookups; p.pending.Add(-1) }()
		ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		real, sure := decoy.AskCrawler(ctx, p.dns, id.IP.String(), domains)
		k.Lock()
		defer k.Unlock()
		switch {
		case sure:
			k.known[id.Addr] = crawler{real: real, until: now.Add(24 * time.Hour)}
		case x.failed < 5: // try again soon, but someone may keep their own DNS from answering
			k.known[id.Addr] = crawler{real: true, until: now.Add(time.Minute), failed: x.failed + 1}
		default:
			k.known[id.Addr] = crawler{until: now.Add(time.Hour), failed: x.failed}
		}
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
