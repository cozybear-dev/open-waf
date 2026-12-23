// Package decoy notices when someone uses a thing that exists only as bait.
package decoy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"openwaf/internal/policy"
)

// CookieValue is what the decoy cookie always holds. It is fixed, because
// changing it would make every returning visitor look like a tamperer.
const CookieValue = "user"

const pageBytes = 64 << 10 // how much of a page is compared

// Set is the bait paths, and what is known about how the app treats them.
type Set struct {
	Own       string // a bait path of our own making, which no app has
	upstream  *url.URL
	client    *http.Client
	known     atomic.Pointer[knowledge]
	cookieOff atomic.Bool
}

type knowledge struct {
	bait    map[string]bool // every path in the policy
	real    map[string]bool // those the app turned out to have
	same    map[string]bool // those answered just like a path that can't exist
	missing *page           // that answer, once known
}

func New(upstream *url.URL, rt http.RoundTripper) *Set {
	s := &Set{upstream: upstream, client: &http.Client{
		Transport: rt, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	s.known.Store(&knowledge{})
	return s
}

// Probe asks the app for a path that can't exist and compares each candidate
// with the answer. The final word is always the app's answer to the visitor,
// since the app may treat the visitor's hostname differently; see Confirms.
func (s *Set) Probe(ctx context.Context, paths []string) error {
	k := &knowledge{bait: map[string]bool{}, real: map[string]bool{}, same: map[string]bool{}}
	for _, p := range paths {
		k.bait[normal(p)] = true
		if s.known.Load().real[normal(p)] {
			k.real[normal(p)] = true // until an answer says otherwise
		}
	}
	defer func() { s.known.Store(k) }()

	var b [12]byte
	rand.Read(b[:])
	missing, err := s.fetch(ctx, "/"+hex.EncodeToString(b[:]))
	if err != nil {
		return err
	}
	if missing.status >= 500 || slices.Contains([]int{400, 408, 421, 429}, missing.status) {
		return fmt.Errorf("the app answered %d to a test request", missing.status)
	}
	k.missing = &missing

	var mu sync.Mutex
	var wg sync.WaitGroup
	var errs []error
	slots := make(chan struct{}, 4)
	for _, p := range paths {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			got, err := s.fetch(ctx, p)
			mu.Lock()
			defer mu.Unlock()
			at := normal(p)
			switch {
			case err != nil:
				errs = append(errs, err)
			case got.same(missing):
				k.same[at] = true
				delete(k.real, at)
			case got.status < 400:
				k.real[at] = true
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

// Path returns the bait path a request asks for, or "" if it asks for none or
// may have been sent by someone else's website.
func (s *Set) Path(r *http.Request) string {
	k := s.known.Load()
	if at := normal(r.URL.Path); k.bait[at] && !k.real[at] && deliberate(r) {
		return at
	}
	return ""
}

// Confirms reports whether the app's answer shows that a bait path isn't
// there. It may read the start of the body, and puts it back.
func (s *Set) Confirms(at string, res *http.Response) bool {
	k := s.known.Load()
	if k.real[at] {
		return false
	}
	if res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusGone {
		return true
	}
	// Some apps never say "not found". Then the answer has to match the one
	// they give to any unknown path.
	if k.missing == nil || !k.same[at] || res.StatusCode != k.missing.status {
		return false
	}
	// When unknown paths lead to a login, a real page looks the same as a
	// missing one, so only trust paths no visitor could have a reason to open.
	if res.StatusCode/100 != 2 {
		return (hidden(at) || at == s.Own) && describe(res, nil, at).same(*k.missing)
	}
	if res.Request == nil || res.Request.Method != http.MethodGet {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, pageBytes))
	rest := io.Reader(res.Body)
	if err != nil {
		rest = failing{err}
	}
	res.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(body), rest), res.Body}
	return err == nil && describe(res, body, at).same(*k.missing)
}

type failing struct{ err error }

func (f failing) Read([]byte) (int, error) { return 0, f.err }

func hidden(p string) bool {
	first, _, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	return strings.HasPrefix(first, ".") && first != ".well-known"
}

// page is what makes two answers alike.
type page struct {
	status   int
	kind     string
	location string
	words    map[string]bool
}

var reWord = regexp.MustCompile(`[A-Za-z]{3,}`)

func (s *Set) fetch(ctx context.Context, p string) (page, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", s.upstream.JoinPath(p).String(), nil)
	if err != nil {
		return page{}, err
	}
	req.Header.Set("User-Agent", "openwaf-probe")
	req.Header.Set("Accept", "text/html,*/*")
	res, err := s.client.Do(req)
	if err != nil {
		return page{}, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, pageBytes))
	if err != nil {
		return page{}, err
	}
	return describe(res, body, p), nil
}

// NoSuchWebsite makes up a website.
func NoSuchWebsite() string {
	var b [8]byte
	rand.Read(b[:])
	return "https://" + hex.EncodeToString(b[:]) + ".invalid"
}

// Welcomes reports whether the app lets a website read an address from the
// browser. It asks without anyone's cookies.
func (s *Set) Welcomes(ctx context.Context, host string, at url.URL, origin string) (bool, error) {
	to := s.upstream.JoinPath(at.EscapedPath())
	to.RawQuery = at.RawQuery
	req, err := http.NewRequestWithContext(ctx, "GET", to.String(), nil)
	if err != nil {
		return false, err
	}
	req.Host = host
	req.Header.Set("User-Agent", "openwaf-probe")
	req.Header.Set("Origin", origin)
	res, err := s.client.Do(req)
	if err != nil {
		return false, err
	}
	res.Body.Close()
	return res.Header.Get("Access-Control-Allow-Origin") == origin, nil
}

func describe(res *http.Response, body []byte, at string) page {
	// Pages often repeat the address they were asked for.
	forget := strings.NewReplacer(at, "", url.QueryEscape(at), "", url.PathEscape(at), "")
	kind, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	out := page{status: res.StatusCode, kind: kind, words: map[string]bool{}}
	if u, err := url.Parse(res.Header.Get("Location")); err == nil {
		u.Scheme, u.Host = "", ""
		out.location = forget.Replace(u.String())
	}
	for _, w := range reWord.FindAllString(forget.Replace(string(body)), -1) {
		out.words[w] = true
	}
	return out
}

func (a page) same(b page) bool {
	if a.status != b.status || a.location != b.location {
		return false
	}
	if a.status/100 != 2 {
		return true
	}
	if a.kind != b.kind {
		return false
	}
	shared := 0
	for w := range a.words {
		if b.words[w] {
			shared++
		}
	}
	all := len(a.words) + len(b.words) - shared
	return all == 0 || float64(shared) >= 0.8*float64(all)
}

func normal(p string) string { return strings.ToLower(path.Clean("/" + p)) }

// Ready reports whether a bait path has been looked for, and the app doesn't
// have it.
func (s *Set) Ready(at string) bool {
	k := s.known.Load()
	return k.missing != nil && k.bait[normal(at)] && !k.real[normal(at)]
}

// Unsure returns which of these paths get the same page as one that can't exist.
// An app that builds its pages in the browser does that for all of them, so one
// that is in use can't be told apart.
func (s *Set) Unsure(paths []string) (out []string) {
	k := s.known.Load()
	for _, p := range paths {
		if k.missing != nil && k.missing.status/100 == 2 && k.same[normal(p)] {
			out = append(out, p)
		}
	}
	return out
}

// Active counts the bait paths the app doesn't have.
func (s *Set) Active() int { k := s.known.Load(); return len(k.bait) - len(k.real) }

// DisableCookie stops using the decoy cookie, for when the app turns out to
// have a cookie of that name itself.
func (s *Set) DisableCookie()      { s.cookieOff.Store(true) }
func (s *Set) CookieEnabled() bool { return !s.cookieOff.Load() }

// CookieChanged reports whether the decoy cookie holds something we never put
// there. It only means something for a visitor who was given one.
func (s *Set) CookieChanged(r *http.Request, p *policy.Policy) bool {
	if p.DecoyCookie == "" || !s.CookieEnabled() {
		return false
	}
	values := cookieValues(r, p.DecoyCookie)
	return len(values) > 0 && !slices.Contains(values, CookieValue)
}

// HasCookie reports whether a request carries a cookie with the decoy's name.
func HasCookie(r *http.Request, name string) bool { return len(cookieValues(r, name)) > 0 }

// cookieValues reads the header itself, because the standard parser skips
// cookies with odd characters, which is just what a tampered one may have.
func cookieValues(r *http.Request, name string) (out []string) {
	for _, h := range r.Header["Cookie"] {
		for part := range strings.SplitSeq(h, ";") {
			if k, v, _ := strings.Cut(strings.TrimSpace(part), "="); k == name {
				out = append(out, strings.Trim(v, `"`))
			}
		}
	}
	return out
}

// Foreign reports whether a request may have been sent by someone else's
// website, without the visitor meaning to.
func Foreign(r *http.Request) bool { return !deliberate(r) }

// Clicked reports whether a request looks like a browser opening a page, which
// may be because of a link that someone posted.
func Clicked(r *http.Request) bool {
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" {
		return mode == "navigate"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html") && r.Header.Get("Accept-Language") != ""
}

// ByHand reports whether someone followed a link from another website, going by
// what browsers say. That website could also open addresses in a hidden frame, or
// move on by itself, but it can't make its visitors click.
func ByHand(r *http.Request) bool {
	h := r.Header
	return h.Get("Sec-Fetch-Mode") == "navigate" && h.Get("Sec-Fetch-Dest") == "document" && h.Get("Sec-Fetch-User") == "?1"
}

// deliberate is false for requests another website can make a visitor's
// browser send, so nobody can get someone else blocked. Browsers say so in
// Sec-Fetch headers, but only to HTTPS sites; elsewhere we go by what an image
// request looks like and where the link was.
func deliberate(r *http.Request) bool {
	h := r.Header
	if strings.Contains(h.Get("Sec-Purpose"), "prefetch") || strings.Contains(h.Get("Purpose"), "prefetch") {
		return false
	}
	if CrossSite(r) || (h.Get("Sec-Fetch-Site") == "" && strings.HasPrefix(h.Get("Accept"), "image/")) {
		return false
	}
	switch h.Get("Sec-Fetch-Dest") {
	case "", "document", "empty":
		return true
	}
	return false
}

// CrossSite reports whether a request comes from a page of another website, as
// far as the browser says.
func CrossSite(r *http.Request) bool {
	h := r.Header
	if site := h.Get("Sec-Fetch-Site"); site != "" {
		return site == "cross-site"
	}
	if ref, err := url.Parse(h.Get("Referer")); err == nil && ref.Host != "" && !strings.EqualFold(ref.Host, r.Host) {
		return true
	}
	// Without a port, since a load balancer may leave that out.
	from, err := url.Parse(h.Get("Origin"))
	return h.Get("Origin") != "" && (err != nil || !strings.EqualFold(from.Hostname(), (&url.URL{Host: r.Host}).Hostname()))
}
