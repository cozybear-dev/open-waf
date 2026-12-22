package proxy

import (
	"bytes"
	"hash/maphash"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"openwaf/internal/clients"
	"openwaf/internal/features"
	"openwaf/internal/limits"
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
