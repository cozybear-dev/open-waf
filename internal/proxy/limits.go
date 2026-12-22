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
func (p *Proxy) attempts(ref string, r *http.Request, in *request.Parsed) (out []signIn) {
	var passwords []string
	first, last := map[string]limits.Name{}, map[string]limits.Name{} // of each field; apps differ in which they use
	var order []string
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
			continue
		}
		v := strings.ToLower(strings.TrimSpace(f.Value))
		if rank == 0 || v == "" {
			continue
		}
		n := limits.Name{Field: f.Loose, Rank: rank, Value: number("account", v)}
		if _, ok := first[f.Loose]; !ok {
			if len(order) >= 32 {
				continue
			}
			first[f.Loose], order = n, append(order, f.Loose)
		}
		last[f.Loose] = n
	}
	var names []limits.Name
	for _, field := range order {
		names = append(names, first[field])
		if last[field] != first[field] {
			names = append(names, last[field])
		}
	}
	page := method(r.Method) + " " + pageOf(in.Others[0])
	try := limits.Try{Page: page, Named: reSignIn.MatchString(path.Base(page)), Names: names, Password: number(append([]string{"password"}, passwords...)...)}
	for _, odd := range []string{"too_many_fields", "encoded_body", "oversize", "unread_body", "unread_stream"} {
		if len(passwords) == 0 && r.Method != http.MethodGet && slices.Contains(in.Ambiguities, odd) && p.logins.Known(page) {
			// Most likely an upload. If the app says that a password is wrong,
			// it was a sign-in, and it counts.
			try.Unread, try.Names, try.Password = true, nil, number("unread", ref)
			out = append(out, signIn{Try: try})
			break
		}
	}
	if n := len(slices.Compact(slices.Sorted(slices.Values(passwords)))); n > 1 || len(passwords) == 1 || (n == 1 && p.logins.Known(page)) {
		out = append(out, signIn{Try: try})
	}
	if user, pass, ok := r.BasicAuth(); ok && pass != "" {
		out = append(out, signIn{Try: limits.Try{Page: "Basic", Names: []limits.Name{{Field: "user", Rank: 1, Value: number("account", strings.ToLower(user))}}, Password: number("password", pass)}, basic: true})
	}
	return out
}

// foreign reports whether another website may have sent a request. Its visitors
// can't be blamed for that, so it is counted apart, but it can't be a way around
// the limits either. Websites that the app works with don't count as others.
func (p *Proxy) foreign(r *http.Request) bool {
	return decoy.CrossSite(r) && !p.partners.has(r.Header.Get("Origin"))
}

// maySignIn holds back those who seem to be guessing passwords.
func (p *Proxy) maySignIn(c *call, r *http.Request, in *request.Parsed) *refusal {
	if !p.cfg.Limits || c.trusted {
		return nil
	}
	for _, s := range p.attempts(c.ev.Ref, r, in) {
		at := clients.Identity{Key: c.id.Addr, Addr: c.id.Addr, Kind: "addr"}
		s.Known = p.tracker.Decide(at, c.now).Established
		s.People = p.items.People(limits.Visitor{Addr: c.id.Addr}, c.now) + p.items.People(limits.Visitor{Addr: c.id.Addr, Regular: true}, c.now)
		s.Regular, s.Who, s.Addr, s.Net = c.ev.Est, c.id.Addr, c.id.Addr, c.id.Net
		if s.Regular && c.id.Kind == "cookie" { // with Basic authentication every guess would be someone else
			s.Who = c.id.Key
		}
		if s.Foreign = p.foreign(r); s.Foreign {
			s.Regular, s.Who, s.Addr, s.Net = false, limits.Elsewhere+c.id.Addr, limits.Elsewhere+c.id.Addr, limits.Elsewhere+c.id.Net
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
	reTicket = regexp.MustCompile(`(?i)(^|&)(ticket|code|token|id_token|state|saml\w*|assertion)=`) // what a sign-in hands to another website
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
	to, err := (&url.URL{Scheme: "http", Host: res.Request.Host, Path: res.Request.URL.Path}).Parse(res.Header.Get("Location"))
	if err != nil || res.Header.Get("Location") == "" {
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
	case status >= 300 && to.Path == "":
		p.judged(c, limits.Unknown)
	case status >= 300:
		back := reSignIn.MatchString(path.Base(to.Path)) && !reTicket.MatchString(to.RawQuery)
		switch {
		case reError.MatchString(to.RawQuery):
			p.judged(c, limits.Denied)
		case !p.hosts.same(to.Host, res.Request.Host) && !back: // on to where they came from
			p.judged(c, limits.Worked)
		case back && !p.hosts.same(to.Host, res.Request.Host):
			p.judged(c, limits.Unknown)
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
	if c.id.Kind != "addr" {
		o.who.Key, o.who.Cookie, o.who.Token = c.id.Key, true, c.id.Kind == "token"
	}
	if o.foreign = p.foreign(r) && !decoy.Clicked(r); o.foreign {
		o.who.Key, o.who.Addr, o.who.Regular = limits.Elsewhere+o.who.Key, limits.Elsewhere+c.id.Addr, false
	}
	c.opening = o
	if !o.who.Token { // for those the app has to say whether it is real
		p.items.Came(o.who, c.now)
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
	if o.asset || !p.pages.has(page) { // the answer has to show what it is
		return nil
	}
	who := o.who
	who.Alone = l.Own[who.Key] > 0
	n, taken := p.items.Take(who, o.limit, o.item, c.now, func(n limits.Count) bool {
		return ok && limits.Over(p.room(l, o), who, n) != limits.Fine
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
	l = p.room(l, o)
	if p.breaker.Open(rule, l.Rev) {
		l.Max *= limits.Paused // the app has changed, but this can't be a way to get everything
	}
	how := limits.Over(l, who, n)
	if !n.New || how == limits.Fine || p.breaker.Releasing(c.now) || p.searchEngine(c, r.UserAgent()) {
		return false
	}
	kind := "items:" + name
	c.ev.Reasons = append(c.ev.Reasons, kind)
	if counts, refused := p.items.Offence(who, name, o.item, c.now); counts && !o.foreign {
		ev := clients.Evidence{Kind: kind, Points: 5, Cap: limits.Blame(l, name, who, n, how, refused)}
		if how == limits.OneTooFar && who.Cookie { // the others there have nothing to do with it
			p.tracker.ChargeSelf(c.id, ev, c.now)
		} else {
			p.tracker.Charge(c.id, ev, c.now)
		}
		c.ev.After = p.standing(c).Stage
	}
	return true
}

// room is the limit for a request. Where the app lets every website use it, its
// own pages may well be on another domain, and there is no telling them apart.
func (p *Proxy) room(l policy.Items, o *opening) policy.Items {
	if o.foreign && p.partners.open() {
		l.Max *= limits.Paused
	}
	return l
}

// guessed reports whether an address has asked for far more that isn't there than
// normal, in requests that nobody can be blamed for: another website may have
// sent them, or a page looks for its pictures.
func (p *Proxy) guessed(c *call) bool {
	l, ok := c.pol.Items[policy.Missing]
	if !ok || p.breaker.Releasing(c.now) {
		return false
	}
	n := p.items.Look(c.opening.nobody(), policy.Missing, c.opening.item, c.now)
	return n.All > max(10*l.Max+n.People*l.Max/2, l.Own[c.id.Addr])
}

// nobody is what an address counts under for requests that nobody is to blame
// for.
func (o *opening) nobody() limits.Visitor {
	if o.foreign {
		return o.who
	}
	at := "i|" + o.who.Addr
	return limits.Visitor{Key: at, Addr: at}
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
	isAsset := (status/100 == 2 && asset(res.Header.Get("Content-Type"))) || (status == http.StatusNotModified && o.asset)
	if o.who.Token && status < 400 {
		p.items.Came(o.who, c.now)
	}
	if o.page != "" && status/100 == 2 && !isAsset {
		p.pages.add(o.page)
	}
	if (o.asset || o.foreign) && !isAsset && status/100 != 3 && p.guessed(c) {
		// Real pictures still come through, and for the rest nobody can tell
		// what is there and what isn't.
		c.ev.Reasons = append(c.ev.Reasons, "items:"+policy.Missing)
		return true
	}
	shown := o.page != "" && !isAsset && (status == http.StatusNotModified || status/100 == 2)
	who := o.who
	if o.page != "" {
		who.Alone = c.pol.Items[o.limit].Own[who.Key] > 0
		switch {
		case !shown && o.counted:
			p.items.Drop(who, o.limit, o.item, c.now)
		case shown && !o.counted:
			l, ok := c.pol.Items[o.limit]
			n, taken := p.items.Take(who, o.limit, o.item, c.now, func(n limits.Count) bool {
				return ok && limits.Over(p.room(l, o), who, n) != limits.Fine
			})
			if !taken && p.tooMany(c, o.limit, n, false, res.Request) {
				c.ev.Items = append(c.ev.Items, tally(who, o.limit, n))
				return true
			} else if !taken {
				p.items.Add(who, o.limit, o.item, c.now)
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
		p.items.Add(o.nobody(), policy.Missing, o.item, c.now)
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
	x, ok := k.known[c.id.Addr]
	k.Unlock()
	if ok && c.now.Before(x.until) {
		return x.real
	}
	id, now := c.id, c.now
	p.lookUp(func() { p.verify(id, domains, now) })
	return true
}

// lookUp does something that takes time after the answer, if there is a slot.
func (p *Proxy) lookUp(do func()) bool {
	select {
	case p.lookups <- struct{}{}:
	default:
		return false
	}
	p.pending.Add(1)
	go func() {
		defer func() { <-p.lookups; p.pending.Add(-1) }()
		do()
	}()
	return true
}

// verify asks DNS whether an address is that of a search engine. When DNS doesn't
// answer it believes so, but not for ever: someone may keep their own from it.
func (p *Proxy) verify(id clients.Identity, domains []string, now time.Time) bool {
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	real, sure := decoy.AskCrawler(ctx, p.dns, id.IP.String(), domains)
	k := &p.crawlers
	k.Lock()
	defer k.Unlock()
	if k.known == nil || len(k.known) > 10_000 {
		k.known = map[string]crawler{}
	}
	x := k.known[id.Addr]
	switch {
	case sure:
		x = crawler{real: real, until: now.Add(24 * time.Hour)}
	case x.failed < 5:
		x = crawler{real: true, until: now.Add(time.Minute), failed: x.failed + 1}
	default:
		x = crawler{until: now.Add(time.Hour), failed: x.failed}
	}
	k.known[id.Addr] = x
	return x.real
}

// pages are those that have shown something other than a picture or the like.
// Until then, and where they never do, only the answer says whether it counts.
type pages struct {
	sync.RWMutex
	known map[string]bool
}

func (s *pages) has(page string) bool {
	s.RLock()
	defer s.RUnlock()
	return s.known[page]
}

func (s *pages) add(page string) {
	if s.has(page) {
		return
	}
	s.Lock()
	defer s.Unlock()
	if s.known == nil || len(s.known) >= 10_000 {
		s.known = map[string]bool{}
	}
	s.known[page] = true
}

// hosts are the names under which regulars know the app. An attacker can send
// any other.
type hosts struct {
	sync.Mutex
	known map[string]bool
}

func bare(host string) string {
	return strings.TrimPrefix(strings.ToLower((&url.URL{Host: host}).Hostname()), "www.")
}

func (h *hosts) add(host string) {
	h.Lock()
	defer h.Unlock()
	if h.known == nil {
		h.known = map[string]bool{}
	}
	if len(h.known) < 100 {
		h.known[bare(host)] = true
	}
}

// same reports whether a redirect stays with the app.
func (h *hosts) same(to, asked string) bool {
	to, asked = bare(to), bare(asked)
	h.Lock()
	defer h.Unlock()
	return to == asked || h.known[to] || strings.HasSuffix(to, "."+asked) || strings.HasSuffix(asked, "."+to)
}

// partners are other websites that the app lets use it from the browser, such as
// a shop whose pages and data are on different domains.
type partners struct {
	sync.Mutex
	known map[string]bool // false while it isn't sure
	any   bool            // the app lets in everyone, so that says nothing
}

func (s *partners) has(origin string) bool {
	if origin == "" || origin == "null" {
		return false
	}
	s.Lock()
	defer s.Unlock()
	return s.known[origin] && !s.any
}

// open reports whether the app lets in every website.
func (s *partners) open() bool {
	s.Lock()
	defer s.Unlock()
	return s.any
}

// welcome notes a website that the app lets in by name. It first makes sure that
// the app doesn't do so for any website that asks.
func (p *Proxy) welcome(res *http.Response) {
	origin, s := res.Request.Header.Get("Origin"), &p.partners
	if res.Header.Get("Access-Control-Allow-Origin") == "*" && decoy.CrossSite(res.Request) {
		s.Lock()
		s.any = true
		s.Unlock()
		return
	}
	if origin == "" || origin == "null" || res.Header.Get("Access-Control-Allow-Origin") != origin || !decoy.CrossSite(res.Request) || res.Request.Method != http.MethodGet {
		return
	}
	s.Lock()
	_, seen := s.known[origin]
	if s.known == nil {
		s.known = map[string]bool{}
	}
	stop := seen || s.any || len(s.known) >= 100
	if !stop {
		s.known[origin] = false
	}
	s.Unlock()
	if stop {
		return
	}
	at, host := *res.Request.URL, res.Request.Host
	forget := func() { s.Lock(); delete(s.known, origin); s.Unlock() }
	if !p.lookUp(func() {
		ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		// The same address has to let in this one and not a made-up one, or we
		// can't be sure of anything.
		this, err := p.decoys.Welcomes(ctx, host, at, origin)
		any, err2 := p.decoys.Welcomes(ctx, host, at, decoy.NoSuchWebsite())
		if err != nil || err2 != nil || (!this && !any) {
			forget()
			return
		}
		s.Lock()
		defer s.Unlock()
		s.any = s.any || any
		s.known[origin] = true
	}) {
		forget()
	}
}

var reAsks = regexp.MustCompile(`(?i)type\s*=\s*["']?password`)

// formSeeker looks for a password field in a page while it passes.
type formSeeker struct {
	io.ReadCloser
	tail  []byte
	ended bool
	done  func(found, whole bool)
}

func (f *formSeeker) Read(b []byte) (int, error) {
	n, err := f.ReadCloser.Read(b)
	if f.ended {
		return n, err
	}
	f.tail = append(f.tail, b[:n]...)
	found := reAsks.Match(f.tail)
	if found || err != nil {
		f.ended = true
		f.done(found, err == io.EOF)
		f.tail = nil
	} else if len(f.tail) > 40 {
		f.tail = bytes.Clone(f.tail[len(f.tail)-40:])
	}
	return n, err
}
