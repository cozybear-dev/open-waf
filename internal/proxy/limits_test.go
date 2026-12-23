package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"openwaf/internal/config"
	"openwaf/internal/limits"
	"openwaf/internal/policy"
)

const loginPage = `<!DOCTYPE html><html><body><p>Wrong password</p><form method="post"><input name="user"><input type="password" name="password"></form></body></html>`

// signInApp takes passwords in every way we know of. The right one is "right".
func signInApp(w http.ResponseWriter, r *http.Request) {
	user, pass := r.PostFormValue("user"), r.PostFormValue("password")
	ok := user != "" && pass == "right"
	to := func(good, bad string) {
		if ok {
			bad = good
		}
		http.Redirect(w, r, bad, http.StatusFound)
	}
	h := w.Header()
	switch r.URL.Path {
	case "/form": // like WordPress
		if ok {
			http.Redirect(w, r, "/admin/", http.StatusFound)
			return
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, loginPage)
	case "/page": // answers with a page either way
		h.Set("Content-Type", "text/html")
		if ok {
			io.WriteString(w, "<h1>Welcome</h1>")
		} else {
			io.WriteString(w, loginPage)
		}
	case "/login":
		to("/account", "/login")
	case "/session":
		to("/login/verify", "/sign-in?from=here")
	case "/embedded":
		to("/", "/?error=credentials")
	case "/home":
		if r.Header.Get("X-Elsewhere") != "" {
			to("/start", "/home")
			return
		}
		to("/home", "/home")
	case "/api/login":
		var in struct{ Email, Password string }
		json.NewDecoder(r.Body).Decode(&in)
		h.Set("Content-Type", "application/json")
		if in.Password != "right" {
			w.WriteHeader(http.StatusUnauthorized)
		}
		io.WriteString(w, `{}`)
	case "/basic":
		if _, p, _ := r.BasicAuth(); p != "right" {
			w.WriteHeader(http.StatusUnauthorized)
		}
	case "/register":
		w.WriteHeader(http.StatusUnprocessableEntity)
	case "/portal": // signs in for another website
		to("https://portal.example/login/cas?ticket=ST-1", "/portal?error=1")
	case "/my-account": // like many web shops
		if ok {
			http.Redirect(w, r, "/my-account", http.StatusFound)
			return
		}
		h.Set("Content-Type", "text/html")
		io.WriteString(w, loginPage)
	case "/users/new": // for staff; asks for the next one
		h.Set("Content-Type", "text/html")
		io.WriteString(w, "Added. "+loginPage)
	default:
		h.Set("Content-Type", "text/html")
		io.WriteString(w, "ok")
	}
}

// login signs in at a page the way that page wants it.
func login(p *Proxy, at, addr, user, pass string, hdr ...string) (status int, body string) {
	form := url.Values{"user": {user}, "password": {pass}, "csrf": {fmt.Sprint(time.Now().UnixNano())}}.Encode()
	hdr = append(slices.Clone(hdr), "Accept", "text/html", "Accept-Encoding", "gzip")
	method := "POST"
	switch at {
	case "/api/login":
		form = fmt.Sprintf(`{"email":%q,"password":%q}`, user, pass)
		hdr = append(hdr, "Content-Type", "application/json")
	case "/basic":
		method, form = "GET", ""
		hdr = append(hdr, "Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+pass)))
	default:
		hdr = append(hdr, "Content-Type", "application/x-www-form-urlencoded")
	}
	w := do(p, method, at, addr, form, hdr...)
	return w.Code, w.Body.String()
}

// homes are where the people live who use a site already. What only one of them
// shows says little about how a page answers.
var homes = []string{"198.51.100.77", "198.51.101.77", "198.51.102.77"}

// inUse makes a page known as one where people sign in: they mistype, get in, and
// do so again later.
func inUse(p *Proxy, c *clock, pages ...string) {
	for range 2 {
		for _, at := range pages {
			for _, home := range homes {
				login(p, at, home, "somebody at "+home, "typo")
				login(p, at, home, "somebody at "+home, "right")
			}
		}
		c.advance(2 * time.Minute)
	}
}

var signInPages = []string{"/form", "/page", "/login", "/session", "/embedded", "/api/login", "/basic", "/portal", "/my-account"}

func TestStuffingIsStopped(t *testing.T) {
	t.Parallel()
	for _, at := range signInPages {
		p, c := setup(t, signInApp, quiet)
		inUse(p, c, at)
		tries := 0
		for n := range 30 {
			if code, _ := login(p, at, attacker, fmt.Sprint("victim", n), "guess"); code == 403 {
				break
			}
			tries++
			c.advance(5 * time.Second)
		}
		if tries < 5 || tries > 12 || stageOf(p, attacker) != 4 {
			t.Errorf("%s: blocked after %d accounts, stage %d", at, tries, stageOf(p, attacker))
		}
	}
}

// An office signs in through one address, now and then with a typo.
func TestOfficeSignsIn(t *testing.T) {
	t.Parallel()
	for _, at := range signInPages {
		p, c := setup(t, signInApp, quiet)
		inUse(p, c, at)
		for n := range 60 {
			who := fmt.Sprint("person", n)
			if n%3 == 0 {
				if code, _ := login(p, at, visitor, who, "typo"); code == 403 || code == 429 {
					t.Fatalf("%s: person %d refused: %d", at, n, code)
				}
			}
			if code, _ := login(p, at, visitor, who, "right"); code == 403 || code == 429 {
				t.Fatalf("%s: person %d refused: %d", at, n, code)
			}
			c.advance(2 * time.Second)
		}
		if s := stageOf(p, visitor); s != 0 {
			t.Errorf("%s: stage %d", at, s)
		}
	}
}

func TestPageIsPassedOnWhole(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, signInApp, quiet)
	if code, body := login(p, "/form", visitor, "ann", "wrong"); code != 200 || body != loginPage {
		t.Errorf("%d %q", code, body)
	}
	if code, body := login(p, "/page", visitor, "ann", "right"); code != 200 || body != "<h1>Welcome</h1>" {
		t.Errorf("%d %q", code, body)
	}
}

func TestGuessingOnePassword(t *testing.T) {
	t.Parallel()
	p, c := setup(t, signInApp, quiet)
	jar := regular(p, c, visitor)
	inUse(p, c, "/login")
	codes := map[int]int{}
	for n := range 100 {
		code, body := login(p, "/login", visitor, "ann", fmt.Sprint("guess", n), "Cookie", jar)
		if codes[code]++; code == 429 && !strings.Contains(body, "Please wait") {
			t.Errorf("%s", body)
		}
		c.advance(time.Second)
	}
	if codes[302] > 12 || codes[403] > 0 {
		t.Errorf("%v", codes)
	}
	if code := do(p, "GET", "/", visitor, "", "Cookie", jar).Code; code != 200 || !p.tracker.Decide(p.ids.Identify(withCookie(visitor, jar), c.now()), c.now()).Established {
		t.Errorf("a regular who forgot a password is no longer one: %d", code)
	}
	n := 0
	for _, e := range logged(t, p) {
		if e.Action == "limit" && e.Refused() && slices.Equal(e.Reasons, []string{limits.Again}) {
			n++
		}
	}
	if n != codes[429] {
		t.Errorf("%d of %d in the log", n, codes[429])
	}
}

func withCookie(addr, jar string) *http.Request {
	r, _ := http.NewRequest("GET", "/", nil)
	r.RemoteAddr = addr + ":1"
	r.Header.Set("Cookie", jar)
	return r
}

func TestWhatIsNoSignIn(t *testing.T) {
	t.Parallel()
	p, c := setup(t, signInApp, quiet)
	for n := range 40 {
		form := fmt.Sprintf("user=u%d&password=a&password_confirm=a", n)
		if n%2 == 0 {
			form = fmt.Sprintf("user=u%d&password=&pin_code=1234", n)
		}
		if w := do(p, "POST", "/register", visitor, form, "Content-Type", "application/x-www-form-urlencoded"); w.Code != 422 {
			t.Fatal(w.Code)
		}
		if w := do(p, "GET", "/basic", visitor, "", "Authorization", fmt.Sprint("Bearer token", n)); w.Code != 401 {
			t.Fatal(w.Code)
		}
		c.advance(time.Second)
	}
	// We can't tell how these ended.
	for n := range 40 {
		login(p, "/home", visitor, fmt.Sprint("u", n), "x")
		c.advance(time.Second)
	}
	if s := stageOf(p, visitor); s != 0 {
		t.Errorf("stage %d", s)
	}
}

func TestLoginFailureSetting(t *testing.T) {
	t.Parallel()
	p, c := setup(t, signInApp, quiet, func(c *config.Config) { c.LoginFailure = "status=302 redirect=/home" })
	for range 2 { // no page of its own for that
		do(p, "POST", "/home", "198.51.100.77", "user=ann&password=right", "Content-Type", "application/x-www-form-urlencoded", "X-Elsewhere", "1")
		c.advance(2 * time.Minute)
	}
	for n := range 14 {
		login(p, "/home", attacker, fmt.Sprint("u", n), "x")
		login(p, "/login", visitor, fmt.Sprint("u", n), "right")
		c.advance(time.Second)
	}
	if a, v := stageOf(p, attacker), stageOf(p, visitor); a != 4 || v != 0 {
		t.Errorf("stages %d and %d", a, v)
	}
}

func TestLimitsSwitchedOff(t *testing.T) {
	t.Parallel()
	for name, tweak := range map[string]func(*config.Config){
		"by setting": func(c *config.Config) { c.Limits = false },
		"trusted":    func(c *config.Config) { c.TrustedSources = []string{attacker} },
	} {
		p, _ := setup(t, signInApp, quiet, tweak)
		for n := range 40 {
			if code, _ := login(p, "/login", attacker, fmt.Sprint("u", n), "x"); code != 302 {
				t.Fatalf("%s: %d", name, code)
			}
		}
	}
	p, c := setup(t, signInApp, quiet, watching)
	inUse(p, c, "/login")
	for n := range 60 {
		if code, _ := login(p, "/login", attacker, fmt.Sprint("u", n%3), fmt.Sprint(n)); code != 302 {
			t.Fatalf("watching: %d", code)
		}
		c.advance(time.Second)
	}
	n := 0
	for _, e := range logged(t, p) {
		if e.Action == "limit" && e.Watched {
			n++
		}
	}
	if n < 20 {
		t.Errorf("only %d in the log", n)
	}
}

// An app that goes away in the middle must not leave attempts hanging.
func TestSignInWithoutAnAnswer(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			panic(http.ErrAbortHandler)
		}
	}, quiet)
	for n := range 40 {
		if code, _ := login(p, "/login", visitor, fmt.Sprint("u", n), "x"); code != 502 {
			t.Fatalf("%d: %d", n, code)
		}
	}
}

// shopWithOrders has orders 1 to 5000. Every tenth is someone else's.
func shopWithOrders(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	var n int
	switch fmt.Sscanf(r.URL.Path, "/orders/%d", &n); {
	case r.URL.Path == "/product" || n > 0 && n <= 5000 && n%10 != 0:
		h.Set("Content-Type", "text/html")
		io.WriteString(w, "<h1>thing</h1>")
	case n > 0 && n <= 5000:
		w.WriteHeader(http.StatusForbidden)
	case strings.HasPrefix(r.URL.Path, "/photo/"):
		h.Set("Content-Type", "image/jpeg")
	case r.URL.Path == "/":
		h.Set("Content-Type", "text/html")
	default:
		http.NotFound(w, r)
	}
}

func limited(t *testing.T, app http.HandlerFunc, tweak ...func(*config.Config)) (*Proxy, *clock) {
	p, c := setup(t, app, append(tweak, quiet)...)
	pol := policy.Default()
	pol.Version = 1
	pol.Items = map[string]policy.Items{"/orders/{int}": {Max: 25, Mean: 3}, "/product": {Max: 25, Mean: 3}, "/photo/{int}": {Max: 25}, policy.Missing: {Max: 20, Mean: 1}}
	put(t, p, pol)
	return p, c
}

func TestHarvestingIsStopped(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		address func(n int) string
		cookie  bool
	}{
		"orders":        {func(n int) string { return fmt.Sprint("/orders/", n*10+1) }, false},
		"with a cookie": {func(n int) string { return fmt.Sprint("/orders/", n*10+1) }, true},
		"products":      {func(n int) string { return fmt.Sprint("/product?id=", n) }, false},
		"written otherwise": {func(n int) string {
			return fmt.Sprint([]string{"/Orders/", "/orders/./", "//orders/", "/ORDERS;x/"}[n%4], n*10+1)
		}, false},
		"a rare page":       {func(n int) string { return fmt.Sprint("/product?id=1&nr=", n) }, false},
		"with extra fields": {func(n int) string { return fmt.Sprintf("/product?id=%d&x%d_id=1&ref=%d", n, n%7, n) }, false},
	} {
		p, k := limited(t, func(w http.ResponseWriter, r *http.Request) {
			r.URL.Path = strings.ToLower(strings.NewReplacer("/./", "/", "//", "/", ";x", "").Replace(r.URL.Path))
			shopWithOrders(w, r)
		})
		var hdr []string
		if c.cookie {
			hdr = []string{"Cookie", cookies(p, attacker)}
		}
		codes := map[int]int{}
		for n := range 500 {
			codes[do(p, "GET", c.address(n), attacker, "", hdr...).Code]++
			k.advance(time.Second)
		}
		if codes[200] != 25 || codes[403] < 80 {
			t.Errorf("%s: %v, stage %d", name, codes, stageOf(p, attacker))
		}
	}
}

func TestEnumerationIsStopped(t *testing.T) {
	t.Parallel()
	for name, address := range map[string]func(n int) string{
		"other people's": func(n int) string { return fmt.Sprint("/orders/", (n+1)*10) },
		"made up":        func(n int) string { return fmt.Sprint("/orders/", 9000+n) },
		"any":            func(n int) string { return "/" + strings.Repeat("a", n%17+1) + strings.Repeat("b", n/17) },
	} {
		p, k := limited(t, shopWithOrders)
		tries := 0
		for n := range 400 {
			if do(p, "GET", address(n), attacker, "").Code == 403 && stageOf(p, attacker) == 4 {
				break
			}
			tries++
			k.advance(time.Second)
		}
		if tries < 20 || tries > 260 {
			t.Errorf("%s: %d tries", name, tries)
		}
	}
}

func TestWhoMayOpenMore(t *testing.T) {
	t.Parallel()
	p, c := limited(t, shopWithOrders)
	jar := regular(p, c, visitor)
	codes := map[int]int{}
	for n := range 200 {
		codes[do(p, "GET", fmt.Sprint("/orders/", n*10+1), visitor, "", "Cookie", jar).Code]++
	}
	if codes[200] != 100 || codes[429] != 100 {
		t.Errorf("a regular: %v", codes)
	}
	if !p.tracker.Decide(p.ids.Identify(withCookie(visitor, jar), c.now()), c.now()).Established {
		t.Error("no longer a regular")
	}
	if code := do(p, "GET", "/orders/11", visitor, "", "Cookie", jar).Code; code != 200 {
		t.Errorf("one that was open before: %d", code)
	}
	for n := range 200 { // things that pages load by themselves, or that aren't pages
		if code := do(p, "GET", fmt.Sprint("/photo/", n), "198.51.100.9", "").Code; code != 200 {
			t.Fatalf("photo %d: %d", n, code)
		}
		if code := do(p, "GET", fmt.Sprint("/thumb/", n), "198.51.100.9", "", "Sec-Fetch-Dest", "image", "Sec-Fetch-Site", "same-origin").Code; code != 404 {
			t.Fatalf("missing picture %d: %d", n, code)
		}
	}
}

func TestSearchEnginesMayOpenAll(t *testing.T) {
	t.Parallel()
	const agent = "Mozilla/5.0 (compatible; Googlebot/2.1)"
	p, c := limited(t, shopWithOrders)
	p.dns = fakeDNS{attacker: "crawl.example.net.", visitor: "crawl-1.googlebot.com."}
	refused := map[string]int{}
	for n := range 100 {
		for _, who := range []string{attacker, visitor} {
			if code := do(p, "GET", fmt.Sprint("/orders/", n*10+1), who, "", "User-Agent", agent).Code; code != 200 {
				refused[who]++
			}
		}
		p.settle()
		c.advance(time.Second)
	}
	if refused[visitor] != 0 || refused[attacker] < 70 {
		t.Errorf("%v", refused)
	}
}

// A new version of the app opens a lot more on every page.
func TestLimitThatHoldsUpRegularsIsPaused(t *testing.T) {
	t.Parallel()
	p, c := limited(t, shopWithOrders)
	jars, addrs := regulars(t, p, c, 5)
	codes := map[int]int{}
	for n := range 300 {
		for i := range jars {
			codes[do(p, "GET", fmt.Sprint("/orders/", n*10+1), addrs[i], "", "Cookie", jars[i]).Code]++
		}
	}
	codes[do(p, "GET", "/orders/4001", "198.51.100.20", "").Code]++
	if codes[429]+codes[403] > 0 {
		t.Errorf("%v", codes)
	}
}

func TestWatchingLimitsNobody(t *testing.T) {
	t.Parallel()
	p, c := limited(t, shopWithOrders, watching)
	for n := range 100 {
		if code := do(p, "GET", fmt.Sprint("/orders/", n*10+1), attacker, "").Code; code != 200 {
			t.Fatal(code)
		}
		c.advance(time.Second)
	}
	counted, held := 0, 0
	for _, e := range logged(t, p) {
		for _, x := range e.Items {
			if x.Page == "/orders/{int}" {
				counted = max(counted, x.N)
			}
		}
		if e.Action == "limit" && e.Watched {
			held++
		}
	}
	if counted != 26 || held < 10 {
		t.Errorf("counted %d, %d would have been held", counted, held)
	}
}

func TestPagesWithoutALimitOfTheirOwn(t *testing.T) {
	t.Parallel()
	p, _ := limited(t, shopWithOrders)
	pol := *p.policy.Current()
	pol.Version = 2
	pol.Items = map[string]policy.Items{policy.Other: {Max: 25}, "/product": {Max: policy.NoLimit}}
	put(t, p, &pol)
	codes := map[string]map[int]int{"/orders/": {}, "/product?id=": {}}
	for at := range codes {
		for n := range 60 {
			codes[at][do(p, "GET", fmt.Sprint(at, n*10+1), map[string]string{"/orders/": attacker, "/product?id=": visitor}[at], "").Code]++
		}
	}
	if codes["/orders/"][200] != 25 || codes["/product?id="][200] != 60 {
		t.Errorf("%v", codes)
	}
}

func TestPageThatAsksForTheNextOne(t *testing.T) {
	t.Parallel()
	p, c := setup(t, signInApp, quiet)
	for n := range 60 {
		if code, _ := login(p, "/users/new", visitor, fmt.Sprint("colleague", n), "first-password"); code != 200 {
			t.Fatalf("user %d: %d", n, code)
		}
		c.advance(10 * time.Second)
	}
}

// Another website can make a visitor's browser send anything, many times over.
func TestSentByAnotherWebsite(t *testing.T) {
	t.Parallel()
	p, c := limited(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			signInApp(w, r)
			return
		}
		shopWithOrders(w, r)
	})
	inUse(p, c, "/login")
	foreign := []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors", "Sec-Fetch-Dest", "empty"}
	for n := range 100 {
		do(p, "GET", fmt.Sprint("/nothing/", n), visitor, "", foreign...)
		do(p, "GET", fmt.Sprint("/orders/", n*10+1), visitor, "", foreign...)
		login(p, "/login", visitor, fmt.Sprint("u", n), "x", "Origin", "http://evil.test")
		c.advance(3 * time.Second)
	}
	if s := stageOf(p, visitor); s != 0 {
		t.Errorf("stage %d", s)
	}
	if code := do(p, "GET", "/orders/4001", visitor, "").Code; code != 200 {
		t.Errorf("an order: %d", code)
	}
	if code, _ := login(p, "/login", visitor, "bob", "right"); code != 302 {
		t.Errorf("signing in: %d", code)
	}
}

func TestSignInsCantBeHidden(t *testing.T) {
	t.Parallel()
	for name, send := range map[string]func(p *Proxy, addr string, n int) int{
		"another password": func(p *Proxy, addr string, n int) int {
			return do(p, "POST", "/login?old_password=x", addr, fmt.Sprintf("user=victim%d&password=x", n), "Content-Type", "application/x-www-form-urlencoded").Code
		},
		"twice": func(p *Proxy, addr string, n int) int {
			return do(p, "POST", "/login", addr, fmt.Sprintf("user=victim%d&password=x&password=x", n), "Content-Type", "application/x-www-form-urlencoded").Code
		},
		"compressed": func(p *Proxy, addr string, n int) int {
			var b bytes.Buffer
			z := gzip.NewWriter(&b)
			fmt.Fprintf(z, `{"email":"victim%d","password":"x"}`, n)
			z.Close()
			return do(p, "POST", "/api/login", addr, b.String(), "Content-Type", "application/json", "Content-Encoding", "gzip").Code
		},
		"next to basic": func(p *Proxy, addr string, n int) int {
			return do(p, "GET", "/basic?password=x", addr, "", "Authorization", "Basic "+base64.StdEncoding.EncodeToString(fmt.Appendf(nil, "victim%d:x", n))).Code
		},
		"behind many others": func(p *Proxy, addr string, n int) int {
			return do(p, "POST", "/login?"+strings.Repeat("&a=", 600), addr, fmt.Sprintf("user=victim%d&password=x", n), "Content-Type", "application/x-www-form-urlencoded").Code
		},
		"behind many others in the form": func(p *Proxy, addr string, n int) int {
			return do(p, "POST", "/login", addr, strings.Repeat("a=&", 600)+fmt.Sprintf("user=victim%d&password=x", n), "Content-Type", "application/x-www-form-urlencoded").Code
		},
		"as if compressed": func(p *Proxy, addr string, n int) int {
			return do(p, "POST", "/login", addr, fmt.Sprintf("user=victim%d&password=x", n), "Content-Type", "application/x-www-form-urlencoded", "Content-Encoding", "br").Code
		},
		"with a space": func(p *Proxy, addr string, n int) int {
			return do(p, "POST", "/login", addr, fmt.Sprintf("+user=victim%d&+password=x", n), "Content-Type", "application/x-www-form-urlencoded").Code
		},
		"spelled otherwise": func(p *Proxy, addr string, n int) int {
			return do(p, "POST", []string{"/login", "//login", "/LOGIN", "/login;a=1", "/./login"}[n%5], addr, fmt.Sprintf("user=victim%d&password=x", n), "Content-Type", "application/x-www-form-urlencoded").Code
		},
	} {
		p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
			r.URL.Path = strings.TrimSuffix(strings.ToLower(strings.NewReplacer("/./", "/", "//", "/", ";a=1", "").Replace(r.URL.Path)), "/")
			if r.Header.Get("Content-Encoding") == "gzip" { // as many frameworks do
				r.Body, _ = gzip.NewReader(r.Body)
			}
			signInApp(w, r)
		}, quiet)
		inUse(p, c, "/login", "/api/login", "/basic")
		reached := 0
		for n := range 100 {
			if code := send(p, attacker, n); code != 403 && code != 429 {
				reached++
			}
			c.advance(time.Second)
		}
		if reached > 12 {
			t.Errorf("%s: %d of 100 reached the app", name, reached)
		}
	}
}

func TestManyAtTheSameTime(t *testing.T) {
	t.Parallel()
	p, _ := limited(t, func(w http.ResponseWriter, r *http.Request) { time.Sleep(20 * time.Millisecond); shopWithOrders(w, r) })
	do(p, "GET", "/orders/1", "198.51.100.8", "") // so that it is known what is there
	var got atomic.Int64
	var wg sync.WaitGroup
	for n := range 200 {
		wg.Go(func() {
			if do(p, "GET", fmt.Sprint("/orders/", n*10+1), attacker, "").Code == 200 {
				got.Add(1)
			}
		})
	}
	wg.Wait()
	if got.Load() != 25 {
		t.Errorf("%d of 200", got.Load())
	}
	// Pictures at an address like that of a page aren't held up.
	for n := range 60 {
		wg.Go(func() {
			if code := do(p, "GET", fmt.Sprint("/photo/", n), visitor, "", "Accept", "image/avif,image/webp,*/*").Code; code != 200 {
				t.Errorf("photo: %d", code)
			}
		})
	}
	wg.Wait()
}

func TestAddressesWithMoreBehindThem(t *testing.T) {
	t.Parallel()
	for name, address := range map[string]func(n int) string{
		"after a script":     func(n int) string { return fmt.Sprintf("/product.php/%c%c?id=%d", 'a'+n%26, 'a'+n/26, n) },
		"any name for it":    func(n int) string { return fmt.Sprintf("/invoice?invoice=%d", n) },
		"ever another place": func(n int) string { return fmt.Sprintf("/%c%c/%d", 'a'+n%26, 'a'+n/26, n) },
	} {
		p, k := limited(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, "<h1>thing</h1>")
		})
		pol := *p.policy.Current()
		pol.Version, pol.Items = 2, map[string]policy.Items{policy.Other: {Max: 25}}
		put(t, p, &pol)
		got := 0
		for n := range 100 {
			if do(p, "GET", address(n), attacker, "").Code == 200 {
				got++
			}
			k.advance(time.Second)
		}
		if got != 25 {
			t.Errorf("%s: %d", name, got)
		}
	}
	// A clock in the address doesn't make it another thing.
	p, k := limited(t, shopWithOrders)
	for range 100 {
		if code := do(p, "GET", fmt.Sprintf("/product?id=1&_=%d&w=%d", k.now().UnixMilli(), k.now().Unix()%900), visitor, "").Code; code != 200 {
			t.Fatal(code)
		}
		k.advance(7 * time.Second)
	}
}

// One view of a page asks for forty things, and an impatient visitor reloads.
func TestImpatientVisitor(t *testing.T) {
	t.Parallel()
	p, c := limited(t, shopWithOrders)
	for range 15 {
		for n := range 40 {
			do(p, "GET", fmt.Sprint("/orders/", n*10+1), visitor, "")
		}
		c.advance(8 * time.Second)
	}
	if s := stageOf(p, visitor); s > 1 {
		t.Errorf("stage %d", s)
	}
	p.breaker.Release(c.now().Add(48 * time.Hour))
	if code := do(p, "GET", "/orders/4001", visitor, "").Code; code != 200 {
		t.Errorf("%d right after a new version", code)
	}
}

func TestMissingPictures(t *testing.T) {
	t.Parallel()
	p, _ := limited(t, shopWithOrders)
	for n := range 200 {
		do(p, "GET", fmt.Sprintf("/static/thumb%d.jpg", n), visitor, "")
		do(p, "GET", fmt.Sprintf("/thumb/%d", n), visitor, "", "Accept", "image/webp,*/*")
	}
	if s := stageOf(p, visitor); s != 0 {
		t.Errorf("stage %d", s)
	}
}

func TestSchoolClassSignsIn(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, func(w http.ResponseWriter, r *http.Request) { time.Sleep(50 * time.Millisecond); signInApp(w, r) }, quiet)
	var wg sync.WaitGroup
	for n := range 30 {
		wg.Go(func() {
			if code, _ := login(p, "/login", visitor, fmt.Sprint("pupil", n), "right"); code != 302 {
				t.Errorf("pupil %d: %d", n, code)
			}
		})
	}
	wg.Wait()
}

func TestAdvertWithACode(t *testing.T) {
	t.Parallel()
	p, c := limited(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<h1>Welcome</h1>")
	})
	pol := *p.policy.Current()
	pol.Version, pol.Items = 2, map[string]policy.Items{policy.Other: {Max: 25}, policy.Missing: {Max: 20}}
	put(t, p, &pol)
	for n := range 80 {
		for _, at := range []string{fmt.Sprintf("/?gclid=Cj0KCQiA%dabcXYZabcXYZ%dabc&utm_id=%d", n, n*7, n), fmt.Sprintf("/activate/f3a9b1c2d4e5f6a7%016x", n)} {
			w := do(p, "GET", at, visitor, "", "Accept", "text/html")
			if w.Code != 200 {
				t.Fatalf("%s, visitor %d: %d", at, n, w.Code)
			}
			jar := strings.Split(w.Header().Get("Set-Cookie"), ";")[0]
			for range 3 {
				if code := do(p, "GET", "/about", visitor, "", "Cookie", jar).Code; code != 200 {
					t.Fatalf("visitor %d goes on: %d", n, code)
				}
			}
		}
		c.advance(20 * time.Second)
	}
}

// Whoever is asked to wait gets a cookie, and then counts by themselves.
func TestRefusalMakesAcquaintance(t *testing.T) {
	t.Parallel()
	p, _ := limited(t, shopWithOrders)
	for n := range 25 {
		do(p, "GET", fmt.Sprint("/orders/", n*10+1), visitor, "")
	}
	w := do(p, "GET", "/orders/4001", visitor, "", "Accept", "text/html")
	if w.Code != 429 || w.Header().Get("Set-Cookie") == "" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	if code := do(p, "GET", "/orders/4001", visitor, "", "Cookie", strings.Split(w.Header().Get("Set-Cookie"), ";")[0]).Code; code != 200 {
		t.Errorf("with the cookie: %d", code)
	}
}

func TestSaysItIsAPicture(t *testing.T) {
	t.Parallel()
	for name, hdr := range map[string][]string{
		"destination":     {"Sec-Fetch-Dest", "image", "Sec-Fetch-Site", "same-origin"},
		"accepts":         {"Accept", "image/webp,*/*"},
		"another website": {"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors"},
	} {
		p, _ := limited(t, shopWithOrders)
		got, tried := 0, 0
		for n := range 400 {
			if w := do(p, "GET", fmt.Sprint("/orders/", n*10+1), attacker, "", hdr...); w.Code == 200 && strings.Contains(w.Body.String(), "thing") {
				got++
			}
			if do(p, "GET", fmt.Sprint("/guess", n), attacker, "", hdr...).Code == 404 {
				tried++
			}
		}
		if got > 25 || tried > 210 {
			t.Errorf("%s: %d orders and %d guesses", name, got, tried)
		}
	}
}

// Asking again so that the app says no doesn't take an order off the count.
func TestAskedAgainAndRefused(t *testing.T) {
	t.Parallel()
	p, _ := limited(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") == "x/y" {
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		shopWithOrders(w, r)
	})
	got := 0
	for n := range 100 {
		at := fmt.Sprint("/orders/", n*10+1)
		if do(p, "GET", at, attacker, "").Code == 200 {
			got++
		}
		do(p, "GET", at, attacker, "", "Accept", "x/y")
	}
	if got != 25 {
		t.Errorf("%d orders", got)
	}
}

// Many programs send the password only after they were asked for it.
func TestProgramThatWaitsToBeAsked(t *testing.T) {
	t.Parallel()
	p, c := limited(t, func(w http.ResponseWriter, r *http.Request) {
		if _, pass, _ := r.BasicAuth(); pass != "right" {
			w.Header().Set("WWW-Authenticate", `Basic realm="files"`)
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	for n := range 300 {
		at := fmt.Sprintf("/files/report%c%c.txt", 'a'+n%26, 'a'+n/26)
		if code := do(p, "GET", at, visitor, "").Code; code != 401 {
			t.Fatalf("file %d: %d", n, code)
		}
		if code := do(p, "GET", at, visitor, "", "Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("me:right"))).Code; code != 200 {
			t.Fatalf("file %d with the password: %d", n, code)
		}
		c.advance(time.Second)
	}
}

type shakyDNS struct {
	fakeDNS
	fails int
}

func (d *shakyDNS) LookupAddr(ctx context.Context, ip string) ([]string, error) {
	if d.fails--; d.fails >= 0 {
		return nil, &net.DNSError{Err: "timed out", IsTimeout: true}
	}
	return d.fakeDNS.LookupAddr(ctx, ip)
}

func TestSearchEngineWhileDNSIsDown(t *testing.T) {
	t.Parallel()
	for fails, want := range map[int]int{3: 600, 1 << 30: 450} { // the second one never answers
		p, c := limited(t, shopWithOrders)
		p.dns = &shakyDNS{fakeDNS{visitor: "crawl-1.googlebot.com."}, fails}
		got := 0
		for n := range 600 {
			if do(p, "GET", fmt.Sprint("/orders/", n%500*10+1), visitor, "", "User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1)").Code == 200 {
				got++
			}
			p.settle()
			c.advance(time.Second)
		}
		if (fails == 3 && got != want) || (fails > 3 && got > want) {
			t.Errorf("%d failures: %d pages", fails, got)
		}
	}
}

func TestCompressedBodiesAreCountedInFull(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop, quiet)
	r := httptest.NewRequest("POST", "/comments", strings.NewReader("x"))
	r.Header.Set("Content-Encoding", "gzip")
	c := &call{now: p.now(), id: p.ids.Identify(r, p.now())}
	p.reserve(c, r)
	if c.reserved != p.cfg.MaxInspectBytes {
		t.Errorf("%d bytes reserved", c.reserved)
	}
}

func TestSigningUpAtSchool(t *testing.T) {
	t.Parallel()
	p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("password") == "good enough" {
			http.Redirect(w, r, "/auth/account", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusUnprocessableEntity)
	}, quiet)
	for n := range 60 {
		who := fmt.Sprint("pupil", n)
		for _, pass := range []string{"short", "good enough"}[n%2:] {
			if code, _ := login(p, "/signup", visitor, who, pass); code == 403 || code == 429 {
				t.Fatalf("%s: %d", who, code)
			}
		}
		c.advance(15 * time.Second)
	}
}

func TestOrdersAskedForByAnotherWebsite(t *testing.T) {
	t.Parallel()
	p, c := limited(t, shopWithOrders)
	for n := range 200 {
		do(p, "GET", fmt.Sprint("/orders/", n*10+1), visitor, "", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors", "Sec-Fetch-Dest", "empty")
		c.advance(3 * time.Second)
	}
	if s := stageOf(p, visitor); s != 0 {
		t.Errorf("stage %d", s)
	}
}

// On many sites one script does everything, uploads and signing in alike.
func TestUploadsWherePeopleSignIn(t *testing.T) {
	t.Parallel()
	p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("title") == "Upload" {
			io.Copy(io.Discard, r.Body)
			return
		}
		r.URL.Path = "/login"
		signInApp(w, r)
	}, quiet, func(c *config.Config) { c.MaxInspectBytes = 64 << 10 })
	inUse(p, c, "/index.php")
	inUse(p, c, "/login")
	big := "--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.jpg\"\r\n\r\n" + strings.Repeat("a", 200<<10) + "\r\n--x--\r\n"
	for n := range 30 {
		for _, at := range []string{"/index.php?title=Upload", "/login?title=Upload"} {
			if code := do(p, "POST", at, visitor, big, "Content-Type", "multipart/form-data; boundary=x").Code; code != 200 {
				t.Fatalf("upload %d to %s: %d", n, at, code)
			}
		}
	}
	reached := 0
	for n := range 60 { // but nobody hides a guess that way
		body := fmt.Sprintf("x=%s&user=victim%d&password=x", strings.Repeat("a", 100<<10), n)
		if code := do(p, "POST", "/login", attacker, body, "Content-Type", "application/x-www-form-urlencoded").Code; code == 302 {
			reached++
		}
		c.advance(time.Second)
	}
	if reached > 12 {
		t.Errorf("%d of 60 guesses behind a lot of text", reached)
	}
}

// A page with hundreds of broken pictures costs nobody there the working ones.
func TestBrokenPicturesNextToWorkingOnes(t *testing.T) {
	t.Parallel()
	p, c := limited(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/style.css" {
			w.Header().Set("Content-Type", "text/css")
			return
		}
		shopWithOrders(w, r)
	})
	jar := regular(p, c, visitor)
	for n := range 400 {
		do(p, "GET", fmt.Sprintf("/tiles/%d.png", n), visitor, "")
	}
	for name, hdr := range map[string][]string{"stranger": nil, "regular": {"Cookie", jar}} {
		for _, at := range []string{"/style.css", "/photo/12", "/orders/11", "/"} {
			if code := do(p, "GET", at, visitor, "", hdr...).Code; code != 200 {
				t.Errorf("%s, %s: %d", name, at, code)
			}
		}
	}
}

func TestPicturesTheBrowserHasAlready(t *testing.T) {
	t.Parallel()
	p, _ := limited(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") != "" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		shopWithOrders(w, r)
	})
	pol := *p.policy.Current()
	pol.Version, pol.Items = 2, map[string]policy.Items{policy.Other: {Max: 25}}
	put(t, p, &pol)
	for _, again := range []string{"", "x"} {
		for n := range 60 {
			if code := do(p, "GET", fmt.Sprint("/photo/", n), visitor, "", "Accept", "image/avif,*/*", "If-None-Match", again).Code; code == 429 {
				t.Fatalf("picture %d: %d", n, code)
			}
		}
	}
}

// The pages of some apps are on another domain than their data.
func TestAppOnTwoDomains(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		allow func(origin string) string
		blame bool
	}{
		"its own":  {func(string) string { return "https://shop-app.example" }, true},
		"everyone": {func(o string) string { return o }, false}, // then any website could get its visitors blocked
		"a star":   {func(string) string { return "*" }, false},
	} {
		p, k := limited(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Access-Control-Allow-Origin", c.allow(r.Header.Get("Origin")))
			shopWithOrders(w, r)
		})
		hdr := []string{"Origin", "https://shop-app.example", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "empty"}
		do(p, "GET", "/orders/1", visitor, "", hdr...)
		p.settle()
		for n := range 200 {
			do(p, "GET", fmt.Sprint("/orders/", n*10+1), visitor, "", hdr...)
			k.advance(time.Second)
		}
		if blamed := stageOf(p, visitor) > 0; blamed != c.blame {
			t.Errorf("%s: counts against the visitor: %t", name, blamed)
		}
	}
}

func TestAppThatRedirectsToItsOwnName(t *testing.T) {
	t.Parallel()
	for _, to := range []string{"https://example.com/customer/login/", "login.php?msg=2", "//example.com/login"} {
		for _, host := range []string{"example.com", "www.example.com", "example.com:443", "10.0.0.7"} {
			p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				if r.Method != "POST" {
					return
				}
				if r.PostFormValue("password") == "right" {
					w.Header().Set("Location", "https://example.com/account")
				} else {
					w.Header().Set("Location", to)
				}
				w.WriteHeader(http.StatusFound)
			}, quiet)
			do(p, "GET", "/", visitor, "", "Cookie", regular(p, c, visitor)) // by whom we know the app's name
			inUse(p, c, "/customer/login")
			reached := 0
			for n := range 60 {
				r := httptest.NewRequest("POST", "/customer/login", strings.NewReader(fmt.Sprintf("user=victim%d&password=x", n)))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.Host, r.RemoteAddr = host, attacker+":1"
				w := httptest.NewRecorder()
				if p.ServeHTTP(w, r); w.Code == 302 {
					reached++
				}
				c.advance(time.Second)
			}
			if reached > 12 {
				t.Errorf("%s as %s: %d of 60", to, host, reached)
			}
		}
	}
}

func TestAccountNamesInDisguise(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]func(n int) string{
		"many spaces": func(n int) string {
			return fmt.Sprintf("user=victim%d%s&password=x", n, strings.Repeat("+", 250))
		},
		"many times": func(n int) string {
			return fmt.Sprintf("user=a&user=b&user=c&user=d&user=victim%d&password=x", n)
		},
	} {
		p, c := setup(t, signInApp, quiet)
		inUse(p, c, "/form")
		reached := 0
		for n := range 60 {
			if do(p, "POST", "/form", attacker, body(n), "Content-Type", "application/x-www-form-urlencoded").Code == 200 {
				reached++
			}
			c.advance(time.Second)
		}
		if reached > 12 {
			t.Errorf("%s: %d of 60", name, reached)
		}
	}
}

// The page that asks again may be long before it does.
func TestLongPageThatAsksAgain(t *testing.T) {
	t.Parallel()
	p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.PostFormValue("password") != "right" {
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, strings.Repeat("<p>x</p>", 100_000)+loginPage)
			return
		}
		signInApp(w, r)
	}, quiet)
	inUse(p, c, "/login")
	for n := range 14 {
		login(p, "/login", attacker, fmt.Sprint("victim", n), "x")
	}
	if s := stageOf(p, attacker); s != 4 {
		t.Errorf("stage %d", s)
	}
}

func TestSearchEngineTakesBaitWhileDNSIsDown(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop, quiet)
	p.dns = &shakyDNS{fakeDNS{visitor: "crawl-1.googlebot.com."}, 1}
	do(p, "GET", "/.env", visitor, "", "User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1)")
	p.Sync()
	if s := stageOf(p, visitor); s != 0 {
		t.Errorf("stage %d", s)
	}
}

// Twenty people behind one address open four orders each: in the browser, with
// the app's pages on another domain, and with an app on their phones.
func TestTwentyPeopleAtOneAddress(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		allow string
		hdr   func(person int) []string
		most  int // refused
	}{
		"another domain": {"https://front.example", func(n int) []string {
			return []string{"Origin", "https://front.example", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "empty", "Authorization", fmt.Sprint("Bearer person", n)}
		}, 0},
		"open to all": {"*", func(int) []string {
			return []string{"Origin", "https://front.example", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "empty"}
		}, 0},
		"phones": {"", func(n int) []string {
			return []string{"Authorization", fmt.Sprint("Bearer person", n), "User-Agent", "okhttp/5"}
		}, 0},
		"phones without a name": {"", func(int) []string { return []string{"User-Agent", "okhttp/5"} }, 55}, // we can't tell those apart, but they aren't blocked
	} {
		p, k := limited(t, func(w http.ResponseWriter, r *http.Request) {
			if c.allow != "" {
				w.Header().Set("Access-Control-Allow-Origin", c.allow)
			}
			shopWithOrders(w, r)
		})
		do(p, "GET", "/orders/4999", "198.51.100.5", "", c.hdr(99)...)
		p.settle()
		codes := map[int]int{}
		for n := range 80 {
			codes[do(p, "GET", fmt.Sprint("/orders/", n*10+1), visitor, "", c.hdr(n%20)...).Code]++
			k.advance(4 * time.Second)
		}
		if codes[403] > 0 || codes[429] > c.most || do(p, "GET", "/", visitor, "").Code != 200 {
			t.Errorf("%s: %v", name, codes)
		}
	}
}

func TestOneBusyPupil(t *testing.T) {
	t.Parallel()
	p, k := limited(t, shopWithOrders)
	jar := cookies(p, visitor)
	for n := range 200 {
		do(p, "GET", fmt.Sprint("/orders/", n*10+1), visitor, "", "Cookie", jar)
		k.advance(12 * time.Second)
	}
	if code := do(p, "GET", "/", visitor, "").Code; code != 200 {
		t.Errorf("a classmate: %d", code)
	}
}

// An album whose pictures are loaded by a script, all at once.
func TestAlbumLoadedByAScript(t *testing.T) {
	t.Parallel()
	p, k := limited(t, func(w http.ResponseWriter, r *http.Request) { time.Sleep(10 * time.Millisecond); shopWithOrders(w, r) })
	pol := *p.policy.Current()
	pol.Version, pol.Items = 2, map[string]policy.Items{policy.Other: {Max: 25}}
	put(t, p, &pol)
	for album := range 3 {
		var wg sync.WaitGroup
		for n := range 48 {
			wg.Go(func() {
				if code := do(p, "GET", fmt.Sprintf("/photo/%d", album*100+n), visitor, "", "Accept", "*/*", "Sec-Fetch-Dest", "empty", "Sec-Fetch-Site", "same-origin").Code; code != 200 {
					t.Errorf("album %d, picture %d: %d", album, n, code)
				}
			})
		}
		wg.Wait()
		k.advance(time.Minute)
	}
}

// The tokens of a few people have run out, in an app that is open to all.
func TestTokensThatRanOut(t *testing.T) {
	t.Parallel()
	p, _ := limited(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		if strings.HasPrefix(r.URL.Path, "/api/old") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}")
	})
	hdr := []string{"Origin", "https://front.example", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "empty"}
	for n := range 60 {
		do(p, "GET", fmt.Sprintf("/api/old/%c%c", 'a'+n%26, 'a'+n/26), visitor, "", hdr...)
	}
	for _, at := range []string{"/api/me", "/api/config"} {
		if code := do(p, "GET", at, visitor, "", hdr...).Code; code != 200 {
			t.Errorf("%s: %d", at, code)
		}
	}
}

// The app lets in everyone, but says so only when the address is complete.
func TestPartnerNeedsTheWholeAddress(t *testing.T) {
	t.Parallel()
	p, k := limited(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/item" && r.URL.RawQuery == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		shopWithOrders(w, r)
	})
	hdr := []string{"Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "empty"}
	do(p, "GET", "/api/item?id=5", visitor, "", hdr...)
	p.settle()
	for n := range 400 {
		do(p, "GET", fmt.Sprint("/orders/", n*10+1), visitor, "", hdr...)
		k.advance(2 * time.Second)
	}
	if s := stageOf(p, visitor); s != 0 {
		t.Errorf("stage %d", s)
	}
}
