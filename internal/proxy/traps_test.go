package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"openwaf/internal/config"
	"openwaf/internal/policy"
)

const wholePage = "<!DOCTYPE html>\n<html><head><title>Shop</title></head><body><h1>Shop</h1><script>var a = '</body>'</script></body></html>\n"

// site answers the way real apps do: pages, parts of pages, files.
func site(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	switch r.URL.Path {
	case "/", "/about":
	case "/gzip":
		h.Set("Content-Encoding", "gzip")
		z := gzip.NewWriter(w)
		io.WriteString(z, wholePage)
		z.Close()
		return
	case "/part":
		io.WriteString(w, "<div>part</div></body>")
		return
	case "/cached":
		h.Set("Cache-Control", "public, max-age=3600")
	case "/fixed":
		h.Set("Cache-Control", "no-transform")
	case "/download":
		h.Set("Content-Disposition", "attachment; filename=a.html")
	case "/login":
		if r.Method == "POST" {
			http.Redirect(w, r, "/account", http.StatusSeeOther)
			return
		}
	case "/robots.txt":
		h.Set("Content-Type", "text/plain")
		io.WriteString(w, "User-agent: *\nDisallow: /cart")
		return
	default:
		http.NotFound(w, r)
		return
	}
	io.WriteString(w, wholePage)
}

var browser = []string{"Accept", "text/html,application/xhtml+xml,*/*;q=0.8", "Sec-Fetch-Dest", "document", "Sec-Fetch-Site", "none"}

var reTrap = regexp.MustCompile(`/[a-z-]+-[0-9a-f]{4}/[0-9a-f]{16}/`)

func TestTrapsInPages(t *testing.T) {
	t.Parallel()
	p, c := setup(t, site, quiet)
	open := func(path string, hdr ...string) *httptest.ResponseRecorder {
		return do(p, "GET", path, attacker, "", append(append([]string{}, browser...), hdr...)...)
	}
	w := open("/")
	traps := reTrap.FindAllString(w.Body.String(), -1)
	if len(traps) != 2 || traps[0] == traps[1] || !strings.Contains(w.Header().Get("Cache-Control"), "private") {
		t.Fatalf("%v %v %s", traps, w.Header(), w.Body)
	}
	rest := regexp.MustCompile(`<!-- moved: \S+ -->|<template><a href="\S+" rel="nofollow">Archive</a></template>`).ReplaceAllString(w.Body.String(), "")
	if rest != wholePage {
		t.Errorf("something else changed: %q", rest)
	}
	if n := w.Header().Get("Content-Length"); n != "" {
		t.Errorf("says it is %s long", n)
	}
	for name, hdr := range map[string][]string{
		"a script asks": {"Sec-Fetch-Dest", "empty"}, "htmx": {"HX-Request", "true"}, "part of a file": {"Range", "bytes=0-9"}, "in a frame": {"Sec-Fetch-Dest", "iframe"},
		"a search engine": {"User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1)"}, "not after a page": {"Accept", "application/json"},
	} {
		all := map[string]string{}
		for _, l := range [][]string{browser, hdr} {
			for i := 0; i < len(l); i += 2 {
				all[l[i]] = l[i+1]
			}
		}
		var flat []string
		for k, v := range all {
			flat = append(flat, k, v)
		}
		if got := do(p, "GET", "/about", attacker, "", flat...).Body.String(); got != wholePage {
			t.Errorf("%s: %s", name, got)
		}
	}
	for _, path := range []string{"/part", "/cached", "/fixed", "/download", "/nothing"} {
		if got := open(path).Body.String(); reTrap.MatchString(got) {
			t.Errorf("%s: %s", path, got)
		}
	}
	// Compressed pages stay compressed.
	w = open("/gzip", "Accept-Encoding", "gzip, br")
	z, err := gzip.NewReader(w.Body)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(z)
	if err != nil || len(reTrap.FindAll(b, -1)) != 2 || w.Header().Get("Content-Encoding") != "gzip" {
		t.Errorf("compressed: %v %s", err, b)
	}
	// Regulars get pages as they are.
	cookie := regular(p, c, visitor)
	if got := do(p, "GET", "/", visitor, "", append([]string{"Cookie", cookie}, browser...)...).Body.String(); got != wholePage {
		t.Errorf("a regular got %s", got)
	}
	// Following one is no accident.
	if w := open(traps[0]); w.Code != 404 {
		t.Errorf("the trap itself gives %d", w.Code)
	}
	if w := open("/"); w.Code != 403 {
		t.Errorf("after the trap: %d", w.Code)
	}
}

func TestNobodyElseIsCaughtByATrap(t *testing.T) {
	t.Parallel()
	p, c := setup(t, site, quiet)
	trap := reTrap.FindString(do(p, "GET", "/", attacker, "", browser...).Body.String())
	for name, x := range map[string]struct {
		addr string
		hdr  []string
	}{
		"someone it was sent to":        {"192.0.2.50", nil},
		"their own, by another site":    {attacker, []string{"Sec-Fetch-Site", "cross-site"}},
		"their own, as an image":        {attacker, []string{"Sec-Fetch-Site", "same-origin", "Sec-Fetch-Dest", "image"}},
		"their own, fetched in advance": {attacker, []string{"Sec-Purpose", "prefetch"}},
	} {
		do(p, "GET", trap, x.addr, "", x.hdr...)
		if s := stageOf(p, x.addr); s != 0 {
			t.Errorf("%s: stage %d", name, s)
		}
	}
	// A regular may make one mistake.
	cookie := regular(p, c, visitor)
	own := p.traps.Link("link", p.ids.Identify(httptest.NewRequest("GET", "/", nil), c.now()).Addr, c.now())
	r := httptest.NewRequest("GET", own, nil)
	r.RemoteAddr = "192.0.2.1:1234"
	_ = cookie
	p.ServeHTTP(httptest.NewRecorder(), r)
	if s := stageOf(p, "192.0.2.1"); s != 4 {
		t.Errorf("their own: stage %d", s)
	}
}

func TestRobotsAreToldToStayOut(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, site, quiet)
	want := "User-agent: *\nDisallow: " + p.traps.Folder() + "/\nDisallow: /cart\n"
	for _, h := range [][]string{{"Accept-Encoding", "gzip"}, append([]string{"Accept-Encoding", "gzip, br"}, browser...)} {
		w := do(p, "GET", "/robots.txt", attacker, "", h...)
		if n := w.Header().Get("Content-Length"); w.Body.String() != want || (n != "" && n != strconv.Itoa(len(want))) {
			t.Errorf("%v: %q (%s)", h, w.Body, n)
		}
	}
	if do(p, "GET", p.traps.Folder()+"/", attacker, ""); stageOf(p, attacker) != 4 {
		t.Errorf("whoever looks there anyway is at stage %d", stageOf(p, attacker))
	}
}

func TestTrapsCanBeSwitchedOff(t *testing.T) {
	t.Parallel()
	for name, tweak := range map[string]func(*config.Config){
		"by setting": func(c *config.Config) { c.Honeytokens.InjectHTML = false },
		"watching":   watching,
	} {
		p, _ := setup(t, site, quiet, tweak)
		if got := do(p, "GET", "/", attacker, "", browser...).Body.String(); got != wholePage {
			t.Errorf("%s: %s", name, got)
		}
		if got := do(p, "GET", "/robots.txt", attacker, "").Body.String(); strings.Contains(got, p.traps.Folder()) {
			t.Errorf("%s: %s", name, got)
		}
	}
	p, _ := setup(t, site, quiet)
	pol := policy.Default()
	pol.Version, pol.NoTraps = 2, []string{"link"}
	put(t, p, pol)
	if got := do(p, "GET", "/", attacker, "", browser...).Body.String(); len(reTrap.FindAllString(got, -1)) != 1 || strings.Contains(got, "Archive") {
		t.Errorf("one kind off: %s", got)
	}
}

// If the app has a folder of that name, there are no traps.
func TestTrapsStayOutOfTheAppsWay(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.URL.Path+strings.Repeat(" some words", len(r.URL.Path)))
	}, quiet)
	if p.decoys.Ready(p.traps.Folder()) {
		if got := do(p, "GET", "/", attacker, "", browser...).Body.String(); reTrap.MatchString(got) {
			t.Error(got)
		}
	}
}

func TestAPageInPiecesKeepsComing(t *testing.T) {
	t.Parallel()
	next := make(chan bool)
	p, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/slow" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		out, flush := io.Writer(w), func() {}
		if r.Header.Get("Accept-Encoding") == "gzip" {
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			defer z.Close()
			out, flush = z, func() { z.Flush() }
		}
		io.WriteString(out, "<!doctype html><body><p>first</p>")
		flush()
		w.(http.Flusher).Flush()
		<-next
		io.WriteString(out, "<p>second</p></body>")
	}, quiet)
	front := httptest.NewServer(p)
	defer front.Close()
	for _, enc := range []string{"identity", "gzip"} {
		r, _ := http.NewRequest("GET", front.URL+"/slow", nil)
		r.Header.Set("Accept", "text/html")
		r.Header.Set("Accept-Encoding", enc)
		res, err := http.DefaultTransport.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		in := io.Reader(res.Body)
		if enc == "gzip" {
			if in, err = gzip.NewReader(res.Body); err != nil {
				t.Fatal(err)
			}
		}
		var got bytes.Buffer
		for buf := make([]byte, 512); !strings.Contains(got.String(), "first"); {
			n, err := in.Read(buf)
			if got.Write(buf[:n]); err != nil {
				t.Fatalf("%s: %v after %q", enc, err, got.String())
			}
		}
		next <- true
		io.Copy(&got, in)
		res.Body.Close()
		if !strings.Contains(got.String(), "second") || len(reTrap.FindAllString(got.String(), -1)) != 2 {
			t.Errorf("%s: %s", enc, got.String())
		}
	}
}

func TestAFakePasswordGivesBothAway(t *testing.T) {
	t.Parallel()
	reSecret := regexp.MustCompile(`ADMIN_PASSWORD=([0-9a-f]{32})\n`)
	const form = "application/x-www-form-urlencoded"
	basic := func(s string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte("ops:"+s)) }
	for name, use := range map[string]struct {
		caught bool
		send   func(p *Proxy, addr, s string) int
	}{
		"to sign in": {true, func(p *Proxy, a, s string) int {
			return do(p, "POST", "/login", a, "user=ops&password="+s, "Content-Type", form).Code
		}},
		"to sign in, as JSON": {true, func(p *Proxy, a, s string) int {
			return do(p, "POST", "/login", a, `{"user":"ops","password":"`+s+`"}`, "Content-Type", "application/json").Code
		}},
		"as a key":    {true, func(p *Proxy, a, s string) int { return do(p, "GET", "/", a, "", "Authorization", "Bearer "+s).Code }},
		"with a name": {true, func(p *Proxy, a, s string) int { return do(p, "GET", "/", a, "", "Authorization", basic(s)).Code }},
		"in a header": {true, func(p *Proxy, a, s string) int { return do(p, "GET", "/", a, "", "X-Api-Key", s).Code }},
		// What an attacker could trick others into:
		"in a link": {false, func(p *Proxy, a, s string) int { return do(p, "GET", "/?password="+s, a, "").Code }},
		"in a text": {false, func(p *Proxy, a, s string) int {
			return do(p, "POST", "/login", a, "text=look+"+s+"&password=x", "Content-Type", form).Code
		}},
		"as a title": {false, func(p *Proxy, a, s string) int {
			return do(p, "POST", "/login", a, "title="+s+"&password=x", "Content-Type", form).Code
		}},
		"from another website": {false, func(p *Proxy, a, s string) int {
			return do(p, "POST", "/login", a, "user=ops&password="+s, "Content-Type", form, "Sec-Fetch-Site", "cross-site").Code
		}},
	} {
		p, _ := setup(t, site, quiet)
		w := do(p, "GET", "/.env", attacker, "")
		m := reSecret.FindStringSubmatch(w.Body.String())
		if w.Code != 200 || m == nil || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if s := stageOf(p, attacker); s != 4 {
			t.Errorf("whoever asked is at stage %d", s)
		}
		const other = "203.0.113.99"
		code := use.send(p, other, m[1])
		if (code == 403) != use.caught || (stageOf(p, other) == 5) != use.caught || (stageOf(p, attacker) == 5) != use.caught {
			t.Errorf("%s: %d, they are at stage %d, and whoever got it at %d", name, code, stageOf(p, other), stageOf(p, attacker))
		}
	}
}

func TestFakeFilesCanBeSwitchedOff(t *testing.T) {
	t.Parallel()
	for name, tweak := range map[string]func(*config.Config){
		"by setting": func(c *config.Config) { c.Honeytokens.FakeSecrets = false },
		"watching":   watching,
	} {
		p, _ := setup(t, site, quiet, tweak)
		if w := do(p, "GET", "/.env", attacker, ""); w.Code != 404 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	// A file that the app does have is the app's.
	p, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/config.php.bak" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, "mine")
	}, quiet)
	if w := do(p, "GET", "/config.php.bak", attacker, ""); w.Body.String() != "mine" || stageOf(p, attacker) != 0 {
		t.Errorf("%s, stage %d", w.Body, stageOf(p, attacker))
	}
}

func TestOwnBait(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, site, quiet, func(c *config.Config) { c.Honeytokens.Paths = []string{"/Payroll/export.csv", "/about"} })
	do(p, "GET", "/payroll/export.csv", attacker, "")
	if s := stageOf(p, attacker); s != 4 {
		t.Errorf("stage %d after our own bait", s)
	}
	do(p, "GET", "/about", visitor, "") // a page after all
	if s := stageOf(p, visitor); s != 0 {
		t.Errorf("stage %d after a page the app has", s)
	}
	pol := *p.policy.Current()
	pol.Version, pol.NoTraps = 2, []string{"/Payroll/export.csv"}
	put(t, p, &pol)
	if err := p.Probe(t.Context()); err != nil {
		t.Fatal(err)
	}
	do(p, "GET", "/payroll/export.csv", visitor, "")
	if s := stageOf(p, visitor); s != 0 {
		t.Errorf("stage %d after bait that was switched off", s)
	}
}

// An app may send something after the compressed page, or break off. Browsers
// show what they got.
func TestUntidyCompression(t *testing.T) {
	t.Parallel()
	var z bytes.Buffer
	gz := gzip.NewWriter(&z)
	io.WriteString(gz, wholePage)
	gz.Close()
	for name, raw := range map[string][]byte{
		"more after it": append(bytes.Clone(z.Bytes()), "\n\n"...),
		"cut short":     z.Bytes()[:z.Len()-6],
		"not gzip":      []byte(wholePage),
	} {
		p, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Content-Encoding", "gzip")
			w.Write(raw)
		}, quiet)
		srv := httptest.NewServer(p)
		defer srv.Close()
		r, _ := http.NewRequest("GET", srv.URL, nil)
		r.Header.Set("Accept", "text/html")
		r.Header.Set("Accept-Encoding", "gzip")
		res, err := http.DefaultTransport.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(res.Body)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if name != "not gzip" {
			u, err := gzip.NewReader(bytes.NewReader(b))
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			b, _ = io.ReadAll(u)
		}
		if got := string(b); !strings.HasSuffix(got, "</body></html>\n") {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// Whoever once was at an address can't have it blocked for ever.
func TestOldSecretDoesNotBlockWhoeverIsThereNow(t *testing.T) {
	t.Parallel()
	p, c := setup(t, site, quiet)
	secret := func(addr string) string {
		return regexp.MustCompile(`ADMIN_PASSWORD=(\S+)`).FindStringSubmatch(do(p, "GET", "/.env", addr, "").Body.String())[1]
	}
	use := func(addr, s string) {
		do(p, "POST", "/login", addr, "user=admin&password="+s, "Content-Type", "application/x-www-form-urlencoded")
	}
	old := secret(visitor)
	c.advance(25 * time.Hour)
	use("198.51.100.1", old)
	if s := stageOf(p, visitor); s != 0 {
		t.Errorf("a day later: stage %d", s)
	}
	if s := stageOf(p, "198.51.100.1"); s != 5 {
		t.Errorf("who used it: stage %d", s)
	}
	fresh := secret(visitor)
	for n := range 9 {
		use(fmt.Sprintf("198.51.100.%d", 10+n), fresh)
	}
	c.advance(61 * time.Minute)
	if s := stageOf(p, visitor); s >= 4 {
		t.Errorf("each use makes it longer: stage %d", s)
	}
}

func TestSecretSentByAnotherWebsite(t *testing.T) {
	t.Parallel()
	p, c := setup(t, site, quiet)
	jar := regular(p, c, visitor)
	secret := regexp.MustCompile(`ADMIN_PASSWORD=(\S+)`).FindStringSubmatch(do(p, "GET", "/.env", attacker, "").Body.String())[1]
	form := []string{"Content-Type", "application/x-www-form-urlencoded", "Cookie", jar}
	basic := []string{"Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte("ops:"+secret)), "Cookie", jar}
	for name, send := range map[string]func(){
		"a form elsewhere": func() {
			do(p, "POST", "/login", visitor, "password="+secret, append(form, "Origin", "http://evil.test")...)
		},
		"a sandboxed form": func() { do(p, "POST", "/login", visitor, "password="+secret, append(form, "Origin", "null")...) },
		"a link with a login": func() {
			do(p, "GET", "/", visitor, "", append(basic, "Accept", "text/html", "Accept-Language", "en")...)
		},
		"the same from mail": func() {
			do(p, "GET", "/", visitor, "", append(basic, "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Site", "none")...)
		},
	} {
		if send(); do(p, "GET", "/", visitor, "", "Cookie", jar).Code != 200 {
			t.Errorf("%s blocks a regular", name)
		}
	}
	do(p, "POST", "/login", visitor, "wachtwoord="+secret, append(form, "Origin", "http://example.com")...)
	if code := do(p, "GET", "/", visitor, "", "Cookie", jar).Code; code != 403 {
		t.Errorf("using it on the site itself: %d", code)
	}
}

// Someone may post a link to bait where visitors click on it.
func TestOneClickIsForgiven(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, site, quiet)
	click := []string{"Accept", "text/html", "Accept-Language", "en", "Referer", "http://example.com/forum"}
	for _, at := range []string{"/.env", p.traps.Folder() + "/"} {
		addr := map[string]string{"/.env": visitor}[at]
		if addr == "" {
			addr = "198.51.100.44"
		}
		for range 2 {
			do(p, "GET", at, addr, "", click...)
		}
		if s := stageOf(p, addr); s != 1 {
			t.Errorf("%s: stage %d after a click", at, s)
		}
		do(p, "GET", "/backup.sql", addr, "", click...)
		if s := stageOf(p, addr); s != 4 {
			t.Errorf("%s: stage %d after the second piece of bait", at, s)
		}
	}
}

func TestTrapsThatAreOffCatchNobody(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, site, quiet, func(c *config.Config) { c.Honeytokens.Paths = []string{"/wp-login.php", "/old-prices/"} })
	addr := p.ids.Identify(withCookie(visitor, ""), p.now()).Addr
	pol := *p.policy.Current()
	pol.Version, pol.NoTraps = 2, []string{"comment", "link", "robots", "/wp-login.php", "/Old-Prices"}
	at := []string{p.traps.Link("comment", addr, p.now()), p.traps.Link("link", addr, p.now()), p.traps.Folder() + "/", "/wp-login.php", "/old-prices/"}
	put(t, p, &pol)
	p.Probe(t.Context())
	for _, x := range at {
		if do(p, "GET", x, visitor, ""); stageOf(p, visitor) != 0 {
			t.Fatalf("%s: stage %d", x, stageOf(p, visitor))
		}
	}
}

func TestFolderOnAppsWithoutNotFound(t *testing.T) {
	t.Parallel()
	for name, answer := range map[string]http.HandlerFunc{
		"redirects": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/login", http.StatusFound) },
		"refuses":   func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) },
	} {
		p, _ := setup(t, answer, quiet)
		if do(p, "GET", p.traps.Folder()+"/", attacker, ""); stageOf(p, attacker) != 4 {
			t.Errorf("%s: stage %d", name, stageOf(p, attacker))
		}
	}
}

func TestTrustedSourcesMayTakeBait(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, site, quiet, func(c *config.Config) { c.TrustedSources = []string{visitor} })
	if w := do(p, "GET", "/.env", visitor, ""); w.Code != 404 {
		t.Errorf("a security scan gets a made-up file: %d", w.Code)
	}
	if s := stageOf(p, visitor); s != 0 {
		t.Errorf("stage %d", s)
	}
}

func TestWhoGetsTraps(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, site, quiet)
	for name, c := range map[string]struct {
		hdr  []string
		want bool
	}{
		"browser":          {[]string{"Accept", "text/html", "User-Agent", "Mozilla/5.0 (X11) Chrome/143"}, true},
		"curl":             {[]string{"Accept", "*/*", "User-Agent", "curl/8.5"}, true},
		"script":           {[]string{"User-Agent", "python-requests/2.32"}, true},
		"agent":            {[]string{"Accept", "*/*", "User-Agent", "Mozilla/5.0 (compatible; SomeAgent/1.0)"}, true},
		"script in a page": {[]string{"Accept", "*/*", "User-Agent", "Mozilla/5.0 (X11) Chrome/143"}, false},
		"DuckDuckGo":       {[]string{"Accept", "text/html", "User-Agent", "DuckDuckBot/1.1"}, false},
	} {
		if got := reTrap.MatchString(do(p, "GET", "/", visitor, "", c.hdr...).Body.String()); got != c.want {
			t.Errorf("%s: %t", name, got)
		}
	}
	p, _ = setup(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header()["Cache-Control"] = []string{"max-age=0", "no-transform"}
		io.WriteString(w, wholePage)
	}, quiet)
	if got := do(p, "GET", "/", visitor, "", browser...).Body.String(); got != wholePage {
		t.Error("changed a page that must stay as it is")
	}
}
