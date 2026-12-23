package proxy

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"openwaf/internal/config"
	"openwaf/internal/policy"
)

const formType = "application/x-www-form-urlencoded"

// guesses sends 300 guesses, one a second, and counts those that reach the app.
func guesses(c *clock, send func(n int) int) (reached int) {
	for n := range 300 {
		if code := send(n); code != 403 && code != 429 {
			reached++
		}
		c.advance(time.Second)
	}
	return reached
}

// Most pages don't look at a name and a password. That one of them answers says
// nothing about the sign-in page.
func TestSuccessOnAnotherPage(t *testing.T) {
	t.Parallel()
	basic := func(user, pass string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
	}
	for trick, first := range map[string]func(p *Proxy, addr, user, pass string){
		"nothing": func(*Proxy, string, string, string) {},
		"basic": func(p *Proxy, addr, user, pass string) {
			do(p, "GET", "/", addr, "", "Authorization", basic(user, pass))
		},
		"form": func(p *Proxy, addr, user, pass string) {
			do(p, "POST", "/", addr, "user="+user+"&password="+pass, "Content-Type", formType)
		},
		"something else the page does": func(p *Proxy, addr, user, pass string) {
			do(p, "POST", "/login?action=postpass", addr, "user="+user+"&password="+pass, "Content-Type", formType, "X-Do", "postpass")
		},
	} {
		for name, x := range map[string]struct {
			addr, user func(n int) string
			most       int
		}{
			"many accounts, one address":  {func(int) string { return attacker }, func(n int) string { return fmt.Sprint("victim", n) }, 12},
			"one account, one address":    {func(int) string { return attacker }, func(int) string { return "victim" }, 16},
			"one account, many addresses": {func(n int) string { return fmt.Sprintf("198.18.%d.%d", n/200, n%200+1) }, func(int) string { return "victim" }, 60},
		} {
			p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Do") == "postpass" {
					http.Redirect(w, r, "/somewhere", http.StatusFound)
					return
				}
				signInApp(w, r)
			}, quiet)
			inUse(p, c, "/login", "/basic")
			if n := guesses(c, func(n int) int {
				first(p, x.addr(n), x.user(n), fmt.Sprint("guess", n))
				code, _ := login(p, "/login", x.addr(n), x.user(n), fmt.Sprint("guess", n))
				return code
			}); n > x.most {
				t.Errorf("%s, after %s: %d of 300 guesses", name, trick, n)
			}
		}
	}
}

// Some apps take the last value of a field and some the first, and what we don't
// read could be either.
func TestHarmlessPairInFront(t *testing.T) {
	t.Parallel()
	p, c := setup(t, signInApp, quiet, func(c *config.Config) { c.MaxInspectBytes = 8 << 10 })
	inUse(p, c, "/login")
	if n := guesses(c, func(n int) int {
		return do(p, "POST", "/login", attacker, fmt.Sprintf("user=a&password=x&pad=%s&user=victim%d&password=guess", strings.Repeat("a", 9<<10), n), "Content-Type", formType).Code
	}); n > 16 {
		t.Errorf("%d of 300 guesses", n)
	}
	// Someone who signs in with a lot of text around it isn't guessing.
	for n := range 40 {
		if code := do(p, "POST", "/login", visitor, "user=ann&password=right&pad="+strings.Repeat("a", 9<<10), "Content-Type", formType).Code; code != 302 {
			t.Fatalf("time %d: %d", n, code)
		}
	}
	if s := stageOf(p, visitor); s != 0 {
		t.Errorf("stage %d", s)
	}
}

// Where an app sends people after a sign-in, and what that says.
func TestWhereASignInLeads(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		good, bad string // "" for where they came from
		referer   string
		most      int
	}{
		"home without a slash":        {"https://example.com", "/login", "", 12},
		"back with a state":           {"/account", "/login?state=af0ifjsldkj", "", 14},
		"back with a code":            {"/account", "/login?code=5", "", 14},
		"back to a made-up place":     {"/account", "", "http://example.com/", 14},
		"back to another website":     {"/account", "", "https://evil.example/a", 14},
		"back to the sign-in page":    {"/account", "", "http://example.com/login", 12},
		"the page they're on, always": {"", "", "http://example.com/news", 14},
	} {
		app := func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "GET" {
				w.Header().Set("Content-Type", "text/html")
				return
			}
			to := x.bad
			if r.PostFormValue("password") == "right" {
				if to = x.good; r.Header.Get("X-First") != "" {
					to = "/account"
				}
			}
			if to == "" {
				to = r.Header.Get("Referer")
			}
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusFound)
		}
		p, c := setup(t, app, quiet)
		for range 2 {
			do(p, "POST", "/login", "198.51.100.77", "user=somebody&password=right", "Content-Type", formType, "X-First", "1")
			c.advance(2 * time.Minute)
		}
		from := x.referer // people who mistype now and then, at an office
		if from == "" || x.good != "" {
			from = "http://example.com/login"
		}
		jars := map[int]string{}
		for n := range 24 {
			jar := cookies(p, visitor)
			jars[n] = jar
			do(p, "GET", "/", visitor, "", "Cookie", jar)
		}
		for n := range 24 {
			for _, pass := range []string{"typo", "right", "right"}[n%2:] {
				if code := do(p, "POST", "/login", visitor, fmt.Sprintf("user=person%d&password=%s", n, pass), "Content-Type", formType, "Referer", from, "Cookie", jars[n]).Code; code != 302 {
					t.Fatalf("%s: person %d: %d", name, n, code)
				}
			}
			c.advance(20 * time.Second)
		}
		if s := stageOf(p, visitor); s != 0 {
			t.Errorf("%s: the office is at stage %d", name, s)
		}
		if n := guesses(c, func(n int) int {
			return do(p, "POST", "/login", attacker, fmt.Sprintf("user=victim%d&password=guess", n), "Content-Type", formType, "Referer", x.referer).Code
		}); n > x.most+20 { // those are the ones that could be an office
			t.Errorf("%s: %d of 300 accounts", name, n)
		}
		if n := guesses(c, func(n int) int {
			return do(p, "POST", "/login", "198.51.100.200", fmt.Sprintf("user=boss&password=guess%d", n), "Content-Type", formType, "Referer", x.referer).Code
		}); n > x.most+4 {
			t.Errorf("%s: %d of 300 passwords", name, n)
		}
	}
}

// A page elsewhere that keeps loading frames from the app, or moves on to it by
// itself, does so without its visitor.
func TestFramesOnAnotherWebsite(t *testing.T) {
	t.Parallel()
	for name, hdr := range map[string][]string{
		"a frame":       {"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "iframe", "Accept", "text/html", "Accept-Language", "nl"},
		"by itself":     {"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document", "Accept", "text/html", "Accept-Language", "nl"},
		"without https": {"Referer", "http://elsewhere.example/", "Accept", "text/html", "Accept-Language", "nl"},
	} {
		for what, at := range map[string]func(n int) string{
			"missing": func(n int) string { return fmt.Sprintf("/gone-%c%c%c", 'a'+n%26, 'a'+n/26%26, 'a'+n/676) },
			"orders":  func(n int) string { return fmt.Sprint("/orders/", n*10+1) },
		} {
			p, c := limited(t, shopWithOrders)
			for n := range 600 {
				do(p, "GET", at(n), visitor, "", hdr...)
				c.advance(500 * time.Millisecond)
			}
			if code := do(p, "GET", "/", visitor, "").Code; code != 200 || stageOf(p, visitor) != 0 {
				t.Errorf("%s, %s: %d, stage %d", name, what, code, stageOf(p, visitor))
			}
		}
	}
	// Following links is something they do themselves.
	p, c := limited(t, shopWithOrders)
	for n := range 200 {
		do(p, "GET", fmt.Sprint("/orders/", n*10+1), attacker, "", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document", "Sec-Fetch-User", "?1")
		c.advance(time.Second)
	}
	if s := stageOf(p, attacker); s == 0 {
		t.Error("nothing counts any more")
	}
}

// Someone tries out coupon codes, one a second.
func TestGuessingAddresses(t *testing.T) {
	t.Parallel()
	for name, jars := range map[string]int{"plain": 0, "with ten cookies": 10, "with a hundred cookies": 100, "after a hundred made-up tokens": -1} {
		p, c := limited(t, shopWithOrders)
		var jar []string
		for range max(jars, 0) {
			j := cookies(p, attacker)
			do(p, "GET", "/", attacker, "", "Cookie", j)
			jar = append(jar, j)
		}
		if jars < 0 {
			for n := range 100 {
				do(p, "GET", "/", attacker, "", "Authorization", fmt.Sprint("Bearer made-up-", n))
			}
			jar = []string{cookies(p, attacker)}
		}
		do(p, "GET", "/product", visitor, "") // so openwaf knows that it exists
		told := 0                             // whether it is there
		for n := range 3000 {
			var hdr []string
			if jar != nil {
				hdr = []string{"Cookie", jar[n%len(jar)]}
			}
			if code := do(p, "GET", fmt.Sprint("/orders/", 6000+n), attacker, "", hdr...).Code; code == 404 {
				told++
			}
			c.advance(time.Second)
		}
		// Fifty minutes, so what an hour allows counts twice at most.
		if most := map[bool]int{true: 3000, false: 700}[jars == 100]; told > most {
			t.Errorf("%s: %d of 3000", name, told)
		}
		for _, at := range []string{"/", "/product"} { // the rest of the site is there for the others
			if code := do(p, "GET", at, attacker, "", "Cookie", cookies(p, attacker)).Code; code != 200 && jars > 0 {
				t.Errorf("%s: a colleague gets %d for %s", name, code, at)
			}
		}
	}
}

// Dead links cost nobody the pages that are there.
func TestManyDeadLinks(t *testing.T) {
	t.Parallel()
	p, c := limited(t, shopWithOrders)
	jar := cookies(p, visitor)
	for _, at := range []string{"/product", "/orders/11"} {
		do(p, "GET", at, visitor, "", "Cookie", jar)
	}
	for n := range 28 { // far more than normal, but not for long
		do(p, "GET", fmt.Sprintf("/old/%c%c.html", 'a'+n%26, 'a'+n/26), visitor, "", "Cookie", jar)
		c.advance(20 * time.Second)
	}
	for _, at := range []string{"/", "/product", "/orders/11", "/orders/12"} {
		if code := do(p, "GET", at, visitor, "", "Cookie", jar).Code; code != 200 {
			t.Errorf("%s: %d", at, code)
		}
	}
}

// What one regular does is no reason to keep out a newcomer at the same address.
func TestOneRegularTriesStolenPasswords(t *testing.T) {
	t.Parallel()
	p, c := setup(t, signInApp, quiet)
	jar := regular(p, c, visitor)
	inUse(p, c, "/login")
	for n := range 20 {
		login(p, "/login", visitor, fmt.Sprint("victim", n), "stolen", "Cookie", jar)
		c.advance(10 * time.Second)
	}
	if code := do(p, "GET", "/", visitor, "").Code; code != 200 {
		t.Errorf("a newcomer there gets %d", code)
	}
	if code := do(p, "GET", "/", visitor, "", "Cookie", jar).Code; code != 403 {
		t.Errorf("and whoever did it gets %d", code)
	}
}

var acrossSites = []string{"Origin", "https://front.example", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "empty"}

// A font that every website may use says nothing about orders.
func TestFontForEveryone(t *testing.T) {
	t.Parallel()
	p, c := limited(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/font.woff2" {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Content-Type", "font/woff2")
			return
		}
		shopWithOrders(w, r)
	})
	do(p, "GET", "/font.woff2", attacker, "", acrossSites...)
	got := 0
	for n := range 400 {
		if do(p, "GET", fmt.Sprint("/orders/", n*10+1), attacker, "", acrossSites...).Code == 200 {
			got++
		}
		c.advance(time.Second)
	}
	if got > 30 {
		t.Errorf("%d orders", got)
	}
}

// The pages of this app are on another domain, and it lets in either everyone or
// that one.
func TestSchoolSignsInAcrossDomains(t *testing.T) {
	t.Parallel()
	for name, allow := range map[string]string{"everyone": "*", "by name": "https://front.example"} {
		p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Access-Control-Allow-Origin", allow)
			signInApp(w, r)
		}, quiet)
		inUse(p, c, "/api/login")
		do(p, "GET", "/api/me", visitor, "", acrossSites...)
		p.settle()
		began := c.now()
		for n := range 24 { // all with last year's password first
			for _, pass := range []string{"old", "right"} {
				for {
					code, _ := login(p, "/api/login", visitor, fmt.Sprint("pupil", n), pass, acrossSites...)
					if code == 403 {
						t.Fatalf("%s: pupil %d is blocked", name, n)
					}
					if code != 429 {
						break
					}
					if c.advance(10 * time.Second); c.now().Sub(began) > time.Hour {
						t.Fatalf("%s: pupil %d still waits", name, n)
					}
				}
			}
			c.advance(time.Second)
		}
		if took := c.now().Sub(began); took > 10*time.Minute {
			t.Errorf("%s: the class needs %v", name, took)
		}
	}
}

// Another website sends six forms from Ann's browser.
func TestFormsFromAnotherWebsite(t *testing.T) {
	t.Parallel()
	for name, allow := range map[string]string{"apart": "", "everyone may": "*"} {
		p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
			if allow != "" {
				w.Header().Set("Access-Control-Allow-Origin", allow)
			}
			signInApp(w, r)
		}, quiet)
		inUse(p, c, "/login")
		for n := range 6 {
			login(p, "/login", visitor, fmt.Sprint("x", n), "x", acrossSites...)
			c.advance(time.Second)
		}
		hdr := []string{}
		if allow != "" {
			hdr = acrossSites
		}
		if code, _ := login(p, "/login", visitor, "ann", "right", hdr...); code != 302 {
			t.Errorf("%s: Ann gets %d", name, code)
		}
	}
}

// slowDNS is away for a while, and takes its time to say so.
type slowDNS struct {
	fakeDNS
	sync.Mutex
	away func() bool
}

func (d *slowDNS) LookupAddr(ctx context.Context, ip string) ([]string, error) {
	d.Lock()
	defer d.Unlock()
	time.Sleep(time.Millisecond)
	if d.away() {
		return nil, &net.DNSError{Err: "timed out", IsTimeout: true}
	}
	return d.fakeDNS.LookupAddr(ctx, ip)
}

// A search engine asks for four pages at a time while DNS is away for a moment.
func TestBusySearchEngineWhileDNSIsDown(t *testing.T) {
	t.Parallel()
	p, c := limited(t, shopWithOrders)
	back := c.now().Add(2 * time.Minute)
	p.dns = &slowDNS{fakeDNS: fakeDNS{visitor: "crawl-1.googlebot.com."}, away: func() bool { return c.now().Before(back) }}
	refused := 0
	for n := range 100 {
		var all sync.WaitGroup
		codes := make([]int, 4)
		for i := range codes {
			all.Go(func() {
				codes[i] = do(p, "GET", fmt.Sprint("/orders/", (4*n+i)*10+1), visitor, "", "User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1)").Code
			})
		}
		all.Wait()
		p.settle()
		for _, code := range codes {
			if code != 200 {
				refused++
			}
		}
		c.advance(3 * time.Second)
	}
	if refused > 0 {
		t.Errorf("%d of 400 pages refused", refused)
	}
}

// Programs whose address got more room use it, and that is no sign that the app
// has changed.
func TestRoomOfPrograms(t *testing.T) {
	t.Parallel()
	p, c := limited(t, shopWithOrders)
	pol := *p.policy.Current()
	pol.Version++
	own := map[string]int{}
	addr := func(n int) string { return fmt.Sprintf("203.0.%d.1", n) }
	var tokens []string
	for n := range 4 {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = addr(n) + ":1"
		own[p.ids.Identify(r, c.now()).Addr] = 500
		tokens = append(tokens, fmt.Sprint("Bearer program-", n))
	}
	pol.Items = map[string]policy.Items{"/orders/{int}": {Max: 25, Own: own}}
	put(t, p, &pol)
	for n, token := range tokens {
		for range 30 {
			do(p, "GET", "/", addr(n), "", "Authorization", token)
		}
	}
	c.advance(26 * time.Hour)
	for n, token := range tokens {
		for i := range 60 {
			if code := do(p, "GET", fmt.Sprint("/orders/", i*10+1), addr(n), "", "Authorization", token).Code; code != 200 {
				t.Fatalf("program %d, order %d: %d", n, i, code)
			}
		}
	}
	got := 0
	for i := range 200 {
		if do(p, "GET", fmt.Sprint("/orders/", i*10+1), attacker, "").Code == 200 {
			got++
		}
	}
	if got > 30 {
		t.Errorf("the limit is paused: %d orders", got)
	}
}
