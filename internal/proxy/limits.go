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
	basic bool
}

// attempt recognises a sign-in: a request with one password in it. Two are for
// a new account or a new password.
func attempt(r *http.Request, in *request.Parsed) (s signIn, ok bool) {
	password, account, best, passwords := "", "", 9, 0
	for _, f := range in.Fields {
		if f.Value == "" || (f.Loc != "form" && f.Loc != "json" && f.Loc != "query") {
			continue
		}
		if features.PasswordName(f.Name) {
			password = f.Value
			passwords++
		} else if n := features.AccountName(f.Name, f.Value); n > 0 && n < best && len(f.Value) <= 200 {
			account, best = f.Value, n
		}
	}
	switch user, pass, basic := r.BasicAuth(); {
	case passwords == 1:
		s.Page = method(r.Method) + " " + in.Others[0].Route // however it is written
	case passwords == 0 && basic && pass != "":
		s.Page, s.basic, account, password = "Basic", true, user, pass
	default:
		return s, false
	}
	account = strings.ToLower(strings.TrimSpace(account))
	if account != "" {
		s.Account = number("account", account)
	}
	s.Secret = number("secret", account, password)
	return s, true
}

// maySignIn holds back those who seem to be guessing passwords.
func (p *Proxy) maySignIn(c *call, r *http.Request, in *request.Parsed) *refusal {
	if !p.cfg.Limits || c.trusted {
		return nil
	}
	s, ok := attempt(r, in)
	if !ok {
		return nil
	}
	s.Regular, s.Who, s.Addr = c.ev.Est, c.id.Addr, c.id.Addr
	if s.Regular && c.id.Kind == "cookie" { // with Basic authentication every guess would be someone else
		s.Who = c.id.Key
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
	if p.logins.Done(s.Try, how, p.now()) {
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
		p.judged(c, limits.Failed)
	case c.signIn.basic && status < 500:
		p.judged(c, limits.Worked)
	case status >= 400:
		p.judged(c, limits.Unknown)
	case known && failed:
		p.judged(c, limits.Failed)
	case known:
		p.judged(c, limits.Worked)
	case status >= 300:
		back := reSignIn.MatchString(to.Path) && !reNextStep.MatchString(to.Path)
		switch {
		case back || reError.MatchString(to.RawQuery):
			p.judged(c, limits.Failed)
		case to.Path == res.Request.URL.Path: // a form that is on every page, perhaps
			p.judged(c, limits.Unknown)
		default:
			p.judged(c, limits.Worked)
		}
	case kind == "text/html" && res.Header.Get("Content-Encoding") == "":
		// A page that asks for the password again.
		res.Body = &formSeeker{ReadCloser: res.Body, done: func(found, whole bool) {
			switch {
			case found:
				p.judged(c, limits.Failed)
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
	who  limits.Visitor
	page string // "" if there is only one of it
	item uint64
}

// assets are what a page loads by itself.
var assets = []string{"image", "style", "script", "font", "audio", "video", "track", "manifest", "worker", "serviceworker", "sharedworker"}

// mayOpen holds back those who have opened far more different things than anyone
// normally does.
func (p *Proxy) mayOpen(c *call, r *http.Request, in *request.Parsed) *refusal {
	if !p.cfg.Limits || c.trusted || (r.Method != http.MethodGet && r.Method != http.MethodHead) || slices.Contains(assets, r.Header.Get("Sec-Fetch-Dest")) {
		return nil
	}
	at := in.Others[0] // however it is written
	page, parts := c.pol.Page(at.Route), []string{at.Route}
	for _, v := range at.Vars {
		parts = append(parts, v.Value)
	}
	many := strings.Contains(page, "{")
	for _, f := range in.Fields {
		if f.Loc == "query" && f.Value != "" && features.ItemName(f.Loose) {
			many = true
			parts = append(parts, f.Loose, f.Value)
		}
	}
	o := &opening{item: number(parts...)}
	o.who = limits.Visitor{Key: c.id.Addr, Addr: c.id.Addr, Regular: c.ev.Est}
	if c.id.Kind == "cookie" {
		o.who.Key, o.who.Cookie = c.id.Key, true
	}
	c.opening = o
	if !many {
		return nil
	}
	o.page = page
	n := p.items.Look(o.who, page, o.item, c.now)
	if !n.New || !p.tooMany(c, page, n, r.UserAgent()) {
		return nil
	}
	c.ev.Items = p.tally(o, page, n)
	return &refusal{"limit", http.StatusTooManyRequests, c.now.Add(10 * time.Minute)}
}

func (p *Proxy) tally(o *opening, page string, n limits.Count) *events.Items {
	if o.who.Cookie {
		return &events.Items{Page: page, N: n.Own, All: n.All}
	}
	return &events.Items{Page: page, N: n.All}
}

// tooMany compares a count with what is normal, and charges whoever goes on
// after that.
func (p *Proxy) tooMany(c *call, page string, n limits.Count, userAgent string) bool {
	l, ok := c.pol.Items[page]
	if !ok && page != policy.Missing {
		l, ok = c.pol.Items[policy.Other]
	}
	if !ok {
		return false
	}
	rule := breaker.Items + page
	if c.ev.Est {
		p.breaker.Seen(rule, c.id.Key, c.now)
		if p.tally(c.opening, page, n).N > max(l.Max, l.Own[c.opening.who.Key]) {
			p.breaker.Refused(rule, l.Rev, rule, c.id.Key, c.id.Net, c.now)
		}
	}
	over, upTo := limits.Over(l, c.opening.who, n)
	if !over || p.breaker.Open(rule, l.Rev) || p.searchEngine(c, userAgent) {
		return false
	}
	kind := "items:" + page
	c.ev.Reasons = append(c.ev.Reasons, kind)
	p.tracker.Charge(c.id, clients.Evidence{Kind: kind, Points: 5, Cap: upTo}, c.now)
	c.ev.After = p.standing(c).Stage
	return true
}

// opened counts what the app has shown, and what it wouldn't.
func (p *Proxy) opened(c *call, res *http.Response) {
	o := c.opening
	if o == nil || c.trap != "" || (c.bait != "" && len(c.ev.Reasons) > 0) {
		return
	}
	switch status := res.StatusCode; {
	case status == 401 || status == 403 || status == 404 || status == 410:
		n := p.items.Look(o.who, policy.Missing, o.item, c.now)
		p.items.Add(o.who, policy.Missing, o.item, c.now)
		c.ev.Items = p.tally(o, policy.Missing, n)
		if n.New {
			p.tooMany(c, policy.Missing, n, res.Request.UserAgent())
		}
	case o.page != "" && (status == http.StatusNotModified || (status/100 == 2 && !asset(res.Header.Get("Content-Type")))):
		n := p.items.Look(o.who, o.page, o.item, c.now)
		p.items.Add(o.who, o.page, o.item, c.now)
		c.ev.Items = p.tally(o, o.page, n)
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
