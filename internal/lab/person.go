// Package lab tries openwaf on apps and traffic that weren't made for it. The
// real proxy and tuner run on a clock that skips the waiting.
package lab

import (
	"bytes"
	"encoding/json"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
)

// Person is someone with a browser, or a program when Cookies is false.
type Person struct {
	To      http.Handler // openwaf, or the app itself while it is set up
	Addr    string
	Host    string // of the app
	Cookies bool
	Header  http.Header // sent with everything
	Who     Human

	// Note is told of every request and its answer.
	Note func(r *Recorded, a *Answer)

	jar    *cookiejar.Jar
	last   string            // the page they are on
	cached map[string]bool   // files their browser has already
	Memo   map[string]string // whatever the app's script wants to remember
}

// Browsers in use, with the languages people set.
var browsers = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15",
	"Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1",
	"Mozilla/5.0 (Linux; Android 16; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36",
}

func NewPerson(to http.Handler, host, addr string, who Human) *Person {
	jar, _ := cookiejar.New(nil)
	return &Person{To: to, Addr: addr, Host: host, Cookies: true, Who: who, jar: jar, cached: map[string]bool{}, Memo: map[string]string{}, Header: http.Header{
		"User-Agent":      {browsers[len(addr+who.Email)%len(browsers)]},
		"Accept-Language": {strings.ReplaceAll(who.Locale, "_", "-") + ",en;q=0.7"},
	}}
}

// Answer is what came back.
type Answer struct {
	Status int
	Header http.Header
	Body   []byte
	URL    string // of the page, after redirects
}

var reRefusal = regexp.MustCompile(`OW-[A-Z2-7]{16}`)

// Refused reports whether openwaf turned the request away, as opposed to the
// app saying no.
func (a *Answer) Refused() bool {
	switch a.Status {
	case http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusRequestTimeout:
		return a.Header.Get("Cache-Control") == "no-store" && len(a.Body) < 2000 && reRefusal.Match(a.Body)
	}
	return false
}

// Judged reports whether it was refused for what is in it, and not because
// strangers are asked to wait.
func (a *Answer) Judged() bool { return a.Refused() && a.Status != http.StatusTooManyRequests }

// Ref is the reference on the block page.
func (a *Answer) Ref() string { return reRefusal.FindString(string(a.Body)) }

// absolute turns a link on the current page into a whole address.
func (p *Person) absolute(link string) *url.URL {
	base, err := url.Parse(p.last)
	if err != nil || p.last == "" {
		base = &url.URL{Scheme: "http", Host: p.Host, Path: "/"}
	}
	u, err := base.Parse(link)
	if err != nil {
		return base
	}
	return u
}

// Do sends one request as it is and doesn't follow redirects.
func (p *Person) Do(method, target, contentType string, body []byte, hdr ...string) *Answer {
	u := p.absolute(target)
	raw := u.RequestURI()
	if strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "//") {
		raw = target // odd spellings included
	}
	r, err := http.NewRequest(method, "http://"+p.Host+"/", bytes.NewReader(body))
	if err != nil {
		return &Answer{Status: -1}
	}
	if r.URL, err = url.ParseRequestURI(raw); err != nil {
		return &Answer{Status: http.StatusBadRequest} // Go's server says so before openwaf sees it
	}
	r.RequestURI, r.Host, r.RemoteAddr = raw, p.Host, p.Addr+":40000"
	if len(body) == 0 {
		r.Body, r.ContentLength = http.NoBody, 0
	}
	for k, v := range p.Header {
		r.Header[k] = v
	}
	r.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	if p.last != "" {
		r.Header.Set("Referer", p.last)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	if method != "GET" && method != "HEAD" {
		r.Header.Set("Origin", "http://"+p.Host)
	}
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		if r.Header.Set(hdr[i], hdr[i+1]); hdr[i+1] == "" {
			r.Header.Del(hdr[i])
		}
	}
	at := &url.URL{Scheme: "http", Host: p.Host, Path: r.URL.Path}
	if p.Cookies {
		for _, c := range p.jar.Cookies(at) {
			r.AddCookie(c)
		}
	}
	rec := httptest.NewRecorder()
	p.To.ServeHTTP(rec, r)
	res := rec.Result()
	b, _ := io.ReadAll(res.Body)
	if p.Cookies {
		p.jar.SetCookies(at, res.Cookies())
	}
	a := &Answer{Status: res.StatusCode, Header: res.Header, Body: b, URL: "http://" + p.Host + raw}
	if p.Note != nil {
		p.Note(&Recorded{Method: method, URL: raw, Data: string(body), Headers: map[string]string{"content-type": contentType}}, a)
	}
	return a
}

// Open visits a page: it follows redirects and gets the files the browser
// doesn't have yet.
func (p *Person) Open(target string) *Page {
	return p.arrive(p.Do("GET", target, "", nil))
}

func (p *Person) arrive(a *Answer) *Page {
	all := p.follow(a)
	a = all[len(all)-1]
	page := &Page{Answer: a}
	if a.Refused() || !strings.HasPrefix(a.Header.Get("Content-Type"), "text/html") {
		return page
	}
	page = ParsePage(a.Body)
	page.Answer = a
	p.last = a.URL
	for _, link := range page.Assets {
		u := p.absolute(link)
		if at := u.RequestURI(); u.Host == p.Host && !p.cached[at] {
			p.cached[at] = true
			p.Do("GET", at, "", nil, "Accept", "*/*")
		}
	}
	return page
}

// Submit fills in a form and sends it. Without the form nothing happens.
func (p *Person) Submit(f *Form, typed map[string]string, button string) *Page {
	if f == nil {
		return &Page{Answer: &Answer{}}
	}
	v := f.Fill(typed, button)
	if f.Method != "POST" {
		at := p.absolute(f.Action)
		at.RawQuery = v.Encode()
		return p.Open(at.RequestURI())
	}
	ct, body := f.encode(v)
	return p.arrive(p.Do("POST", p.absolute(f.Action).RequestURI(), ct, body))
}

// API sends JSON, as a page's own script does.
func (p *Person) API(method, target string, v any, hdr ...string) *Answer {
	var body []byte
	ct := ""
	if v != nil {
		body, _ = json.Marshal(v)
		ct = "application/json"
	}
	return p.Do(method, target, ct, body, append([]string{"Accept", "application/json, text/plain, */*"}, hdr...)...)
}

// Get reads a value out of a JSON answer by names and positions.
func (a *Answer) Get(at ...any) any {
	d := json.NewDecoder(bytes.NewReader(a.Body))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil {
		return nil
	}
	for _, k := range at {
		switch k := k.(type) {
		case string:
			m, _ := v.(map[string]any)
			v = m[k]
		case int:
			l, _ := v.([]any)
			if k >= len(l) {
				return nil
			}
			v = l[k]
		}
	}
	return v
}

// Follow opens one of the page's links to this site that fit.
func (p *Person) Follow(from *Page, rng *rand.Rand, fits func(link string) bool) *Page {
	var to []string
	for _, l := range from.Links {
		u := p.absolute(l)
		if u.Host == p.Host && u.Scheme == "http" && fits(u.RequestURI()) {
			to = append(to, u.RequestURI())
		}
	}
	if len(to) == 0 {
		return from
	}
	return p.Open(to[rng.IntN(len(to))])
}

// follow goes where redirects lead, as long as that is on the same site.
func (p *Person) follow(a *Answer) []*Answer {
	all := []*Answer{a}
	for range 5 {
		to := a.Header.Get("Location")
		if a.Status/100 != 3 || to == "" {
			break
		}
		p.last = a.URL
		u := p.absolute(to)
		if u.Host != p.Host {
			break
		}
		a = p.Do("GET", u.RequestURI(), "", nil)
		all = append(all, a)
	}
	return all
}

// SetCookie is for cookies that a page's script sets.
func (p *Person) SetCookie(name, value string) {
	p.jar.SetCookies(&url.URL{Scheme: "http", Host: p.Host, Path: "/"}, []*http.Cookie{{Name: name, Value: value, Path: "/"}})
}

// Return is a visit after the app has ended the session: the visitor has to sign
// in again, but it is the same browser.
func (p *Person) Return() {
	at := &url.URL{Scheme: "http", Host: p.Host, Path: "/"}
	var keep []*http.Cookie
	for _, c := range p.jar.Cookies(at) {
		if c.Name == "__ow_id" || c.Name == "acl_role" { // openwaf's
			keep = append(keep, &http.Cookie{Name: c.Name, Value: c.Value, Path: "/"})
		}
	}
	p.jar, _ = cookiejar.New(nil)
	p.jar.SetCookies(at, keep)
	delete(p.Memo, "in")
	delete(p.Memo, "nonce")
}

// Cookie returns the value of one of the app's cookies.
func (p *Person) Cookie(name string) string {
	for _, c := range p.jar.Cookies(&url.URL{Scheme: "http", Host: p.Host, Path: "/"}) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}
