package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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

var signInPages = []string{"/form", "/page", "/login", "/session", "/embedded", "/api/login", "/basic", "/portal", "/my-account"}

func TestStuffingIsStopped(t *testing.T) {
	t.Parallel()
	for _, at := range signInPages {
		p, c := setup(t, signInApp, quiet)
		login(p, at, visitor, "ann", "typo") // so that we know what this page does
		login(p, at, visitor, "ann", "right")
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
		for n := range 200 {
			codes[do(p, "GET", c.address(n), attacker, "", hdr...).Code]++
			k.advance(time.Second)
		}
		if codes[200] != 25 || codes[429] > 130 || stageOf(p, attacker) != 4 {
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
		for n := range 300 {
			if do(p, "GET", address(n), attacker, "").Code == 403 && stageOf(p, attacker) == 4 {
				break
			}
			tries++
			k.advance(time.Second)
		}
		if tries < 20 || tries > 150 {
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
	login(p, "/login", "198.51.100.3", "ann", "right")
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
		login(p, "/login", visitor, "ann", "right")
		login(p, "/api/login", visitor, "ann", "right")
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
