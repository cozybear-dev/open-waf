package proxy

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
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
			}); n > x.most && (trick != "something else the page does" || n > 60) { // of that it can't be sure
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
		most      int // where the answer says nothing it could be an office, so they take turns
	}{
		"home without a slash":        {"https://example.com", "/login", "", 12},
		"back with a state":           {"/account", "/login?state=af0ifjsldkj", "", 60},
		"back with a code":            {"/account", "/login?code=5", "", 60},
		"back to a made-up place":     {"/account", "", "http://example.com/", 60},
		"back in another spelling":    {"/account", "", "http://example.com/x/../a", 60},
		"back to nowhere":             {"/account", "", "http://example.com/%zz", 60},
		"back to no address":          {"/account", "", "a:b", 60},
		"back to another website":     {"/account", "", "https://evil.example/a", 60},
		"back to the sign-in page":    {"/account", "", "http://example.com/login", 12},
		"the page they're on, always": {"", "", "http://example.com/news", 60},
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
		}); n > x.most {
			t.Errorf("%s: %d of 300 accounts", name, n)
		}
		if n := guesses(c, func(n int) int {
			return do(p, "POST", "/login", "198.51.100.200", fmt.Sprintf("user=boss&password=guess%d", n), "Content-Type", formType, "Referer", x.referer).Code
		}); n > 18 {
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
		login(p, "/login", homes[0], "somebody", "right") // so it isn't the app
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

// Offices where one in three mistypes. Whatever the form and the app look like,
// nobody there is ever blocked, and hardly anyone has to wait.
func TestOffices(t *testing.T) {
	t.Parallel()
	type office struct {
		at, extra, referer string
		good, bad          string // where the app sends them; "" is a page, and "-" where they came from
		json               bool
		foreign            []string
	}
	for name, x := range map[string]office{
		"plain":                  {at: "/login", referer: "http://example.com/login", good: "/account", bad: "/login"},
		"a hidden action":        {at: "/login", extra: "&action=login", referer: "http://example.com/login", good: "/account", bad: "/login"},
		"an unusual action":      {at: "/login", extra: "&do=check-user", referer: "http://example.com/login", good: "/account", bad: "/login"},
		"a tenant":               {at: "/login?tenant=acme", referer: "http://example.com/login?tenant=acme", good: "/account", bad: "/login?tenant=acme"},
		"a box on the home page": {at: "/login", referer: "http://example.com/", good: "-", bad: "/login?error=1"},
		"the same without error": {at: "/login", referer: "http://example.com/", good: "-", bad: "-"},
		"a page that asks":       {at: "/login", referer: "http://example.com/news", good: "-", bad: ""},
		"a form elsewhere":       {at: "/login", referer: "https://front.example/", good: "-", bad: "-", foreign: []string{"Origin", "https://front.example", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document"}},
		"json":                   {at: "/api/login", json: true},
	} {
		for _, jars := range []bool{true, false} {
			for _, down := range []bool{false, true} { // whether the sign-in breaks after a while
				broken := false
				p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					if r.Method == "GET" {
						return
					}
					body, _ := io.ReadAll(r.Body)
					ok := strings.Contains(string(body), "right") && !broken
					if x.json {
						if !ok {
							w.WriteHeader(http.StatusUnauthorized)
						}
						return
					}
					to := x.bad
					if ok {
						to = x.good
					}
					switch to {
					case "":
						io.WriteString(w, loginPage)
						return
					case "-":
						to = r.Header.Get("Referer")
					}
					w.Header().Set("Location", to)
					w.WriteHeader(http.StatusFound)
				}, quiet)
				blocked, waits := 0, 0
				send := func(addr, jar, user, pass string) {
					body, kind := "user="+user+"&password="+pass+x.extra, formType
					if x.json {
						body, kind = fmt.Sprintf(`{"user":%q,"password":%q}`, user, pass), "application/json"
					}
					hdr := append([]string{"Content-Type", kind}, x.foreign...)
					if x.referer != "" {
						hdr = append(hdr, "Referer", x.referer)
					}
					if jar != "" {
						hdr = append(hdr, "Cookie", jar)
					}
					switch do(p, "POST", x.at, addr, body, hdr...).Code {
					case 403:
						blocked++
					case 429:
						waits++
					}
				}
				for range 3 { // the page is in use
					send("198.51.100.77", "", "somebody", "right")
					c.advance(2 * time.Minute)
				}
				var all []string
				for n := range 60 {
					jar := ""
					if jars {
						jar = cookies(p, visitor)
						do(p, "GET", "/", visitor, "", "Cookie", jar)
					}
					all = append(all, jar)
					if n%3 == 0 {
						send(visitor, jar, fmt.Sprint("person", n), "typo")
					}
					send(visitor, jar, fmt.Sprint("person", n), "right")
					c.advance(20 * time.Second)
				}
				if blocked > 0 || waits > 0 {
					t.Errorf("%s, cookies %t: %d blocked, %d had to wait", name, jars, blocked, waits)
				}
				if !down {
					continue
				}
				if broken = true; x.good == "-" && x.bad == "-" {
					continue // nobody could tell
				}
				for n := range 60 {
					send(visitor, all[n], fmt.Sprint("person", n), "right")
					c.advance(15 * time.Second)
				}
				if blocked > 0 {
					t.Errorf("%s, cookies %t, sign-in is down: %d blocked", name, jars, blocked)
				}
			}
		}
	}
}

// More ways to make it look as if a sign-in worked, or to hide that it didn't.
func TestAnswersThatHide(t *testing.T) {
	t.Parallel()
	page := []byte("<!DOCTYPE html><html><body><p>Wrong password, please try again</p>" + loginPage)
	p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("password") == "right" {
			http.Redirect(w, r, "/account", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		http.ServeContent(w, r, "", time.Time{}, strings.NewReader(string(page)))
	}, quiet)
	for range 2 {
		do(p, "POST", "/login", "198.51.100.77", "user=somebody&password=right", "Content-Type", formType)
		c.advance(2 * time.Minute)
	}
	if n := guesses(c, func(n int) int {
		return do(p, "POST", "/login", attacker, fmt.Sprintf("user=victim%d&password=x", n), "Content-Type", formType, "Range", "bytes=0-19").Code
	}); n > 14 {
		t.Errorf("a part of the page: %d of 300", n)
	}
	// Hanging up before the answer.
	n := 0
	for i := range 300 {
		ctx, stop := context.WithCancel(context.Background())
		stop()
		r := httptest.NewRequest("POST", "/login", strings.NewReader(fmt.Sprint("user=boss&password=x", i))).WithContext(ctx)
		r.Header.Set("Content-Type", formType)
		r.RemoteAddr = "198.51.100.201:1"
		w := httptest.NewRecorder()
		if p.ServeHTTP(w, r); w.Code != 429 && w.Code != 403 {
			n++
		}
		c.advance(time.Second)
	}
	if n > 20 {
		t.Errorf("hanging up: %d of 300", n)
	}
}

// With cookies of a dozen people, one account is still not up for grabs.
func TestManyGuessesAtOnce(t *testing.T) {
	t.Parallel()
	var reached atomic.Int64
	hold := make(chan struct{})
	p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if strings.Contains(r.URL.Path, "login") && r.PostFormValue("user") == "boss" {
			reached.Add(1)
			<-hold
		}
		signInApp(w, r)
	}, quiet)
	inUse(p, c, "/login")
	for range 12 {
		do(p, "GET", "/", attacker, "", "Cookie", cookies(p, attacker))
	}
	var all sync.WaitGroup
	for n := range 200 {
		all.Go(func() { login(p, "/login", attacker, "boss", fmt.Sprint("guess", n)) })
	}
	time.Sleep(500 * time.Millisecond)
	close(hold)
	all.Wait()
	if n := reached.Load(); n > 41 {
		t.Errorf("%d of 200 guesses at the same moment", n)
	}
}

// A hundred made-up pages between the orders don't hide how many those are.
func TestOrdersBetweenMadeUpPages(t *testing.T) {
	t.Parallel()
	p, c := limited(t, shopWithOrders)
	got, junk := 0, 0
	for n := range 3000 {
		if n%15 == 0 && n > 0 {
			for range 110 {
				junk++
				do(p, "GET", fmt.Sprintf("/x%c%c%c/1", 'a'+junk%26, 'a'+junk/26%26, 'a'+junk/676%26), attacker, "", "Cookie", cookies(p, attacker))
			}
		}
		if do(p, "GET", fmt.Sprint("/orders/", n+n/9+1), attacker, "", "Cookie", cookies(p, attacker)).Code == 200 {
			got++
		}
		c.advance(time.Second)
	}
	if got > 1600 { // a hundred people make room for that many, twice within fifty minutes
		t.Errorf("%d orders", got)
	}
}

// An app of which the pages are on another domain, and which has a lot of them.
func TestManyPagesForEveryone(t *testing.T) {
	t.Parallel()
	p, c := limited(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		shopWithOrders(w, r)
		if strings.HasPrefix(r.URL.Path, "/page-") {
			w.Header().Set("Content-Type", "text/html")
		}
	})
	for n := range 250 {
		do(p, "GET", fmt.Sprintf("/product?x=%d", n), attacker, "", acrossSites...)
		p.settle()
	}
	do(p, "GET", "/orders/1", visitor, "", acrossSites...)
	p.settle()
	got := 0
	for n := range 100 {
		if do(p, "GET", fmt.Sprint("/orders/", n*10+1), visitor, "", acrossSites...).Code == 200 {
			got++
		}
		c.advance(time.Second)
	}
	if got < 100 {
		t.Errorf("%d of 100 orders", got)
	}
}

// A partner's program asks for ninety orders while the app is down for a moment.
func TestProgramDuringAShortOutage(t *testing.T) {
	t.Parallel()
	down := false
	p, c := limited(t, func(w http.ResponseWriter, r *http.Request) {
		if down {
			http.NotFound(w, r)
			return
		}
		shopWithOrders(w, r)
	})
	const token = "Bearer partner"
	for range 30 {
		do(p, "GET", "/", visitor, "", "Authorization", token)
	}
	c.advance(26 * time.Hour)
	order := 0
	next := func() int {
		order++
		return do(p, "GET", fmt.Sprint("/orders/", order*10+1), visitor, "", "Authorization", token).Code
	}
	down = true
	for range 90 {
		next()
		c.advance(time.Second)
	}
	down = false
	for n := range 30 {
		if code := next(); code != 200 {
			t.Fatalf("order %d after that: %d", n, code)
		}
		c.advance(time.Minute)
	}
}

// What an app does when a sign-in fails can be learned from others, but not made
// up by an attacker: one odd attempt first, or one that says nothing.
func TestAppsThatSayLittle(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		good, bad string   // "-" for where they came from, or else what they ask for
		first     []string // what the attacker sends once: a referer, and the form
		referer   string
		extra     string
	}{
		"like Laravel":                 {"/home", "-", []string{"login", "user=a&password=b"}, "http://example.com/foo", ""},
		"like Rails, sent back":        {"/home", "-", []string{"https://elsewhere.example/login", "user=a&password=b"}, "https://elsewhere.example/", ""},
		"like Rails 8":                 {"/", "/session/new", nil, "", ""},
		"a form on the home page":      {"/account", "/", nil, "", ""},
		"a page for staff":             {"/admin/home", "/admin", nil, "", ""},
		"like Symfony":                 {"/home", "/login", nil, "", "&_failure_path=/foo"},
		"the form when a name is gone": {"/home", "/session", []string{"", "password=b"}, "", ""},
	} {
		app := func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			if r.Method == "GET" {
				return
			}
			if r.PostFormValue("user") == "" {
				io.WriteString(w, loginPage)
				return
			}
			to := x.bad
			if r.PostFormValue("password") == "right" {
				to = x.good
			} else if f := r.PostFormValue("_failure_path"); f != "" {
				to = f
			}
			if to == "-" {
				to = r.Header.Get("Referer")
			}
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusFound)
		}
		const at = "/session"
		page := strings.Replace(x.bad, "-", "/login", 1) // where the form is
		p, c := setup(t, app, quiet)
		for n := range 12 { // people with a browser, one in three of whom mistypes
			for _, pass := range []string{"typo", "right"}[min(n%3, 1):] {
				do(p, "POST", at, fmt.Sprintf("203.0.113.%d", n%4+1), fmt.Sprintf("user=person%d&password=%s", n%4, pass), "Content-Type", formType, "Referer", "http://example.com"+page)
			}
			c.advance(2 * time.Minute)
		}
		if x.first != nil {
			do(p, "POST", at, attacker, x.first[1], "Content-Type", formType, "Referer", x.first[0])
		}
		var hdr []string
		if x.referer != "" {
			hdr = []string{"Referer", x.referer}
		}
		if n := guesses(c, func(n int) int {
			return do(p, "POST", at, attacker, fmt.Sprintf("user=victim%d&password=x%s", n, x.extra), append(hdr, "Content-Type", formType)...).Code
		}); n > 60 {
			t.Errorf("%s: %d of 300 accounts", name, n)
		}
		if n := guesses(c, func(n int) int {
			return do(p, "POST", at, "198.51.100.200", fmt.Sprintf("user=boss&password=guess%d%s", n, x.extra), append(hdr, "Content-Type", formType)...).Code
		}); n > 20 {
			t.Errorf("%s: %d of 300 passwords", name, n)
		}
	}
}

// Two hundred people arrive within ten minutes, and a third mistypes.
func TestBusyMorning(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct{ field, extra, bad string }{
		"like Joomla":             {"username", "&option=com_users&task=user.login", "/login"},
		"an action of its own":    {"user", "&action=process", ""},
		"a field we don't know":   {"uname", "", "/login"},
		"someone else's language": {"kasutaja", "&do=kontrolli", ""},
	} {
		for _, jars := range []bool{true, false} {
			p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				switch {
				case r.Method == "GET":
				case r.PostFormValue("password") != "right" && x.bad == "":
					io.WriteString(w, loginPage)
				case r.PostFormValue("password") != "right":
					http.Redirect(w, r, x.bad, http.StatusFound)
				default:
					http.Redirect(w, r, "/account", http.StatusFound)
				}
			}, quiet)
			send := func(addr, jar string, n int, pass string) int {
				hdr := []string{"Content-Type", formType, "Referer", "http://example.com/login"}
				if jar != "" {
					hdr = append(hdr, "Cookie", jar)
				}
				return do(p, "POST", "/login", addr, fmt.Sprintf("%s=person%d&password=%s%s", x.field, n, pass, x.extra), hdr...).Code
			}
			for range 2 {
				for i, home := range homes {
					send(home, "", 1000+i, "typo")
					send(home, "", 1000+i, "right")
				}
				c.advance(2 * time.Minute)
			}
			waits := 0
			for n := range 200 {
				jar := ""
				if jars {
					jar = cookies(p, visitor)
					do(p, "GET", "/login", visitor, "", "Cookie", jar)
				}
				for _, pass := range []string{"typo", "right"}[min(n%3, 1):] {
					if code := send(visitor, jar, n, pass); code == 403 {
						t.Fatalf("%s, cookies %t: person %d is blocked", name, jars, n)
					} else if code == 429 {
						waits++
					}
				}
				c.advance(3 * time.Second)
			}
			if waits > 0 {
				t.Errorf("%s, cookies %t: %d of 266 had to wait", name, jars, waits)
			}
		}
	}
}

// Made-up pages don't hide how many made-up addresses someone tries.
func TestGuessingBetweenMadeUpPages(t *testing.T) {
	t.Parallel()
	p, c := limited(t, shopWithOrders)
	do(p, "GET", "/orders/1", visitor, "")
	for range 10 {
		do(p, "GET", "/", attacker, "", "Cookie", cookies(p, attacker))
	}
	junk := func(n, i int) string { return fmt.Sprintf("/x%c%c%c/%d", 'a'+n%26, 'a'+n/26%26, 'a'+n/676%26, i) }
	for n := range 1000 {
		do(p, "GET", junk(n/10, n%10+1), attacker, "")
	}
	told := 0
	for n := range 2000 {
		if do(p, "GET", fmt.Sprint("/orders/", 6000+n), attacker, "").Code == 404 {
			told++
		}
		if n%8 == 0 {
			do(p, "GET", junk(200+n/8, 1), attacker, "")
		}
		c.advance(time.Second)
	}
	if told > 300 {
		t.Errorf("%d of 2000", told)
	}
}

// Two hundred people with a cookie arrive within ten minutes, a third mistypes,
// and the app sends everyone on to where they were going.
func TestBusyMorningOnTheWayToAPage(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct{ field, referer, bad string }{
		"next, like Flask":       {"&next=/news/%d", "http://example.com/login", "/login"},
		"next, and 401":          {"&next=/news/%d", "http://example.com/login", ""},
		"a box on every page":    {"", "http://example.com/news/%d", "/login"},
		"a box on the home page": {"", "http://example.com/", "/login?error=1"},
		"back whatever happens":  {"", "http://example.com/news/%d", "-"},
		"like Symfony":           {"&_target_path=/news/%d", "http://example.com/login", "/login"},
	} {
		p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			to := x.bad
			if r.Method == "GET" {
				return
			} else if r.PostFormValue("password") == "right" {
				if to = r.PostFormValue("next") + r.PostFormValue("_target_path"); to == "" {
					to = "-"
				}
			} else if to == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if to == "-" {
				to = r.Header.Get("Referer")
			}
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusFound)
		}, quiet)
		put := func(s string, n int) string {
			if strings.Contains(s, "%") {
				return fmt.Sprintf(s, n)
			}
			return s
		}
		send := func(addr, jar string, n int, pass string) int {
			hdr := []string{"Content-Type", formType, "Referer", put(x.referer, n)}
			if jar != "" {
				hdr = append(hdr, "Cookie", jar)
			}
			return do(p, "POST", "/login", addr, fmt.Sprintf("user=person%d&password=%s", n, pass)+put(x.field, n), hdr...).Code
		}
		for range 2 {
			for i, home := range homes {
				send(home, "", 1000+i, "typo")
				send(home, "", 1000+i, "right")
			}
			c.advance(2 * time.Minute)
		}
		waits := 0
		for n := range 200 {
			jar := cookies(p, visitor)
			do(p, "GET", "/login", visitor, "", "Cookie", jar)
			for _, pass := range []string{"typo", "right"}[min(n%3, 1):] {
				if code := send(visitor, jar, n, pass); code == 403 {
					t.Fatalf("%s: person %d is blocked", name, n)
				} else if code == 429 {
					waits++
				}
			}
			c.advance(3 * time.Second)
		}
		if waits > 0 {
			t.Errorf("%s: %d had to wait", name, waits)
		}
		// Those who only guess don't get far, whatever they send along.
		if n := guesses(c, func(n int) int {
			return do(p, "POST", "/login", attacker, fmt.Sprintf("user=victim%d&password=x", n)+put(x.field, n), "Content-Type", formType, "Referer", put(x.referer, n)).Code
		}); n > 60 {
			t.Errorf("%s: %d of 300 accounts", name, n)
		}
	}
}

// One attempt can't teach openwaf what an answer means, for anyone.
func TestOneAttemptTeachesNothing(t *testing.T) {
	t.Parallel()
	previous := "" // like Laravel, which remembers the last page someone saw
	app := func(back bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			if r.Method == "GET" {
				previous = r.URL.Path
				return
			}
			to := "/session/new"
			if r.PostFormValue("password") == "right" {
				to = "/home"
			} else if back {
				if to = r.Header.Get("Referer"); to == "" {
					to = previous
				}
				if strings.HasPrefix(to, "/") {
					to = "http://example.com" + to
				}
			}
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusFound)
		}
	}
	for name, x := range map[string]struct {
		back    bool
		first   []string // a referer and a password, with a cookie that is a day old
		referer string
		get     string
	}{
		"a place to go back to, written shorter": {true, nil, "/foo", ""},
		"the page they saw last":                 {true, nil, "", "/password/reset"},
		"an old cookie":                          {false, []string{"http://example.com/about", "wrong"}, "", ""},
	} {
		p, c := setup(t, app(x.back), quiet)
		jar := regular(p, c, "203.0.113.50")
		for range 2 {
			for _, home := range homes {
				for _, pass := range []string{"typo", "right"} {
					do(p, "POST", "/session", home, "user="+home+"&password="+pass, "Content-Type", formType, "Referer", "http://example.com/session/new")
				}
			}
			c.advance(2 * time.Minute)
		}
		if x.first != nil {
			do(p, "POST", "/session", "203.0.113.50", "user=a&password="+x.first[1], "Content-Type", formType, "Referer", x.first[0], "Cookie", jar)
		}
		var hdr []string
		if x.referer != "" {
			hdr = []string{"Referer", x.referer}
		}
		if x.get != "" {
			do(p, "GET", x.get, attacker, "")
		}
		if n := guesses(c, func(n int) int {
			return do(p, "POST", "/session", attacker, fmt.Sprintf("user=victim%d&password=x", n), append(hdr, "Content-Type", formType)...).Code
		}); n > 60 {
			t.Errorf("%s: %d of 300 accounts", name, n)
		}
		if n := guesses(c, func(n int) int {
			return do(p, "POST", "/session", "198.51.100.200", fmt.Sprint("user=boss&password=x", n), append(hdr, "Content-Type", formType)...).Code
		}); n > 20 {
			t.Errorf("%s: %d of 300 passwords", name, n)
		}
	}
	// Nor does it cost others anything.
	p, c := setup(t, app(true), quiet)
	inUse(p, c, "/session")
	do(p, "POST", "/session", attacker, "user=a&password=x", "Content-Type", formType, "Referer", "http://example.com/home")
	for n := range 200 {
		jar := cookies(p, visitor)
		do(p, "GET", "/", visitor, "", "Cookie", jar)
		if code := do(p, "POST", "/session", visitor, fmt.Sprintf("user=pupil%d&password=right", n), "Content-Type", formType, "Cookie", jar).Code; code != 302 {
			t.Fatalf("pupil %d: %d", n, code)
		}
		c.advance(3 * time.Second)
	}
}

// WordPress sends a visitor back where they came from after another action.
func TestOtherActionOnTheSignInPage(t *testing.T) {
	t.Parallel()
	p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("action") == "postpass" {
			to := r.Header.Get("Referer")
			if to == "" {
				to = "/"
			}
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusFound)
			return
		}
		r.URL.Path = "/form"
		signInApp(w, r)
	}, quiet)
	inUse(p, c, "/wp-login.php")
	do(p, "POST", "/wp-login.php?action=postpass", attacker, "user=a&password=x", "Content-Type", formType, "Referer", "http://example.com/wp-login.php")
	c.advance(61 * time.Second)
	n := 0
	for i := range 400 {
		form := fmt.Sprintf("user=victim%d&password=x", i)
		do(p, "POST", "/wp-login.php?action=postpass", attacker, form, "Content-Type", formType)
		if do(p, "POST", "/wp-login.php", attacker, form, "Content-Type", formType).Code == 200 {
			n++
		}
		c.advance(1700 * time.Millisecond)
	}
	if n > 100 {
		t.Errorf("%d of 400 guesses", n)
	}
}

// A class signs in with last year's password: through a form on the app's other
// domain, or all on one tablet while the sign-in is broken.
func TestClassesThatCantSignIn(t *testing.T) {
	t.Parallel()
	p, c := setup(t, signInApp, quiet)
	inUse(p, c, "/login")
	jar := regular(p, c, "203.0.113.60")
	inUse(p, c, "/login")
	c.advance(5 * time.Minute)
	for n := range 30 {
		who := fmt.Sprint("pupil", n)
		if code, _ := login(p, "/login", visitor, who, "old", "Origin", "https://school.example", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document", "Sec-Fetch-User", "?1"); code == 403 {
			t.Fatalf("other domain: pupil %d is blocked", n)
		}
		if code, _ := login(p, "/login", "203.0.113.60", who, "right but broken", "Cookie", jar); code == 403 {
			t.Fatalf("one tablet: pupil %d is blocked", n)
		}
		c.advance(20 * time.Second)
	}
}

// Colleagues share a customer number, and everyone gets a page of their own.
func TestPagesOfTheirOwn(t *testing.T) {
	t.Parallel()
	for name, to := range map[string]string{"a number": "/customers/4711", "a name": "/acme", "one for each": "/people/%d"} {
		p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			if r.Method == "GET" {
				return
			}
			at := to
			if strings.Contains(at, "%") {
				at = fmt.Sprintf(at, len(r.PostFormValue("login"))*1000+int(r.ContentLength))
			}
			if r.PostFormValue("password") == "wrong" {
				at = "/login"
			}
			http.Redirect(w, r, at, http.StatusFound)
		}, quiet)
		send := func(addr, customer, user, pass string) int {
			return do(p, "POST", "/login", addr, fmt.Sprintf("customer_number=%s&login=%s&password=%s", customer, user, pass), "Content-Type", formType, "Referer", "http://example.com/login").Code
		}
		for range 2 {
			for i, home := range homes {
				send(home, fmt.Sprint("90", i), "somebody", "secret")
			}
			c.advance(2 * time.Minute)
		}
		for n := range 25 {
			if code := send(visitor, "4711", fmt.Sprint("colleague", n), fmt.Sprint("secret", n)); code != 302 {
				t.Errorf("%s: colleague %d gets %d", name, n, code)
			}
			if n%5 == 0 {
				send(homes[0], "900", "somebody", "secret")
			}
			c.advance(20 * time.Second)
		}
	}
}

// Rails 8 sends people back after a wrong password, and says 422 when a form has
// become too old. That isn't what a wrong password looks like.
func TestFormsThatAreTooOld(t *testing.T) {
	t.Parallel()
	p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.PostFormValue("token") == "old":
			w.WriteHeader(http.StatusUnprocessableEntity)
		case r.PostFormValue("password") == "right":
			http.Redirect(w, r, "/", http.StatusFound)
		default:
			http.Redirect(w, r, "/session/new", http.StatusFound)
		}
	}, quiet)
	send := func(addr, user, pass, more string) int {
		return do(p, "POST", "/session", addr, "email_address="+user+"&password="+pass+more, "Content-Type", formType, "Referer", "http://example.com/session/new").Code
	}
	for range 3 {
		for _, home := range homes {
			send(home, home, "right", "&token=old")
			send(home, home, "typo", "")
			send(home, home, "right", "")
		}
		c.advance(2 * time.Minute)
	}
	if n := guesses(c, func(n int) int { return send(attacker, fmt.Sprint("victim", n), "x", "") }); n > 60 {
		t.Errorf("%d of 300 accounts", n)
	}
	if n := guesses(c, func(n int) int { return send("198.51.100.200", "boss", fmt.Sprint("x", n), "") }); n > 20 {
		t.Errorf("%d of 300 passwords", n)
	}
}

// Without a referer it takes what people do next to see that they aren't in.
func TestMistakesWithoutAReferer(t *testing.T) {
	t.Parallel()
	p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("password") == "right" {
			http.Redirect(w, r, "/dashboard", http.StatusFound)
		} else {
			http.Redirect(w, r, "/", http.StatusFound)
		}
	}, quiet)
	for range 3 {
		for _, home := range append(homes, "198.51.103.77", "198.51.104.77") {
			login(p, "/login", home, home, "typo")
			c.advance(8 * time.Second)
			login(p, "/login", home, home, "right")
		}
		c.advance(5 * time.Minute)
	}
	if n := guesses(c, func(n int) int { code, _ := login(p, "/login", attacker, fmt.Sprint("victim", n), "x"); return code }); n > 60 {
		t.Errorf("%d of 300 accounts", n)
	}
}

// Pages that take a name and a password for something else than signing in.
func TestPasswordsForSomethingElse(t *testing.T) {
	t.Parallel()
	p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, fmt.Sprint("/users/", len(r.FormValue("user"))+int(r.ContentLength)), http.StatusFound)
	}, quiet)
	jar := regular(p, c, visitor)
	for _, home := range homes {
		do(p, "POST", "/signup", home, "email="+home+"&password=x", "Content-Type", formType)
	}
	for n := range 100 {
		for name, x := range map[string]struct {
			at, form string
			hdr      []string
		}{
			"a teacher signs up pupils": {"/signup", fmt.Sprintf("email=teacher@example.com&password=pupil%d", n%30), nil},
			"vouchers for a guest":      {"/vouchers", fmt.Sprintf("user=guest&password=code%d", n), nil},
			"a colleague adds users":    {"/users/new", fmt.Sprintf("user=new%d&password=start%d", n, n), []string{"Cookie", jar}},
		} {
			if name == "a teacher signs up pupils" && n >= 30 {
				continue
			}
			if code := do(p, "POST", x.at, visitor, x.form, append(x.hdr, "Content-Type", formType)...).Code; code != 302 {
				t.Fatalf("%s, %d: %d", name, n, code)
			}
		}
		c.advance(3 * time.Second)
	}
}

// Made-up fields right after a restart don't keep openwaf from learning.
func TestMadeUpFieldsDontStopTheLearning(t *testing.T) {
	t.Parallel()
	p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
		to := r.PostFormValue("next")
		if r.PostFormValue("password") != "right" {
			to = "/login"
		}
		http.Redirect(w, r, to, http.StatusFound)
	}, quiet)
	junk := ""
	for n := range 60 {
		junk += fmt.Sprintf("&f%d=/x%d", n, n)
	}
	for range 8 {
		do(p, "POST", "/login", attacker, "user=a&password=b"+junk, "Content-Type", formType)
		junk = strings.ReplaceAll(junk, "&f", "&g")
	}
	inUse(p, c, "/login")
	for range 2 {
		for _, home := range homes {
			for _, pass := range []string{"typo", "right"} {
				do(p, "POST", "/login", home, "user="+home+"&password="+pass+"&next=/news", "Content-Type", formType)
			}
		}
		c.advance(2 * time.Minute)
	}
	for n := range 60 {
		if code := do(p, "POST", "/login", visitor, fmt.Sprintf("user=person%d&password=right&next=/news", n), "Content-Type", formType).Code; code != 302 {
			t.Fatalf("person %d: %d", n, code)
		}
		c.advance(3 * time.Second)
	}
}

// Moodle sends everyone back to the sign-in page, whether they are in or not, and
// its address has no telling name.
func TestLikeMoodle(t *testing.T) {
	t.Parallel()
	const at = "/login/index.php"
	p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method == "POST" {
			http.Redirect(w, r, at, http.StatusSeeOther)
		}
	}, quiet)
	send := func(addr, user, pass string, hdr ...string) int {
		return do(p, "POST", at, addr, "username="+user+"&password="+pass, append(hdr, "Content-Type", formType, "Referer", "http://example.com"+at)...).Code
	}
	for range 3 {
		for _, home := range homes {
			send(home, "pupil at "+home, "right")
		}
		c.advance(2 * time.Minute)
	}
	for n := range 100 { // a school in the morning
		jar := cookies(p, visitor)
		do(p, "GET", at, visitor, "", "Cookie", jar)
		for _, pass := range []string{"typo", "right"}[min(n%3, 1):] {
			if code := send(visitor, fmt.Sprint("pupil", n), pass, "Cookie", jar); code != 303 {
				t.Fatalf("pupil %d: %d", n, code)
			}
		}
		c.advance(3 * time.Second)
	}
	if n := guesses(c, func(n int) int { return send(attacker, fmt.Sprint("victim", n), "x") }); n > 60 {
		t.Errorf("%d of 300 accounts", n)
	}
	if n := guesses(c, func(n int) int { return send("198.51.100.200", "boss", fmt.Sprint("x", n)) }); n > 20 {
		t.Errorf("%d of 300 passwords", n)
	}
	if n := guesses(c, func(n int) int {
		return do(p, "POST", at, "198.51.100.201", fmt.Sprintf("username=random%d&username=chief&password=x%d", n, n), "Content-Type", formType, "Referer", "http://example.com"+at).Code
	}); n > 20 {
		t.Errorf("%d of 300 passwords, with a name in front", n)
	}
}

// Everyone at a company signs in to the page of that company, with a field that
// openwaf doesn't know.
func TestPageOfTheirCompany(t *testing.T) {
	t.Parallel()
	p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/"+r.PostFormValue("account"), http.StatusFound)
	}, quiet)
	send := func(addr, company, who string) int {
		return do(p, "POST", "/login", addr, fmt.Sprintf("account=%s&employee=%s&password=secret-%s", company, who, who), "Content-Type", formType, "Referer", "http://example.com/login").Code
	}
	for range 2 {
		for i, home := range homes {
			send(home, fmt.Sprint("firm-", string(rune('a'+i))), "somebody")
		}
		c.advance(2 * time.Minute)
	}
	for n := range 25 {
		if code := send(visitor, "acme", fmt.Sprint("colleague", n)); code != 302 {
			t.Errorf("colleague %d: %d", n, code)
		}
		c.advance(20 * time.Second)
	}
}

// A school where the form has a field for the pupil that openwaf doesn't know, and
// the app doesn't clearly show who is in.
func TestPupilsWithANumber(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct{ at, to string }{
		"like Moodle":         {"/login/index.php", ""},
		"a page of their own": {"/login", "/people/"},
	} {
		p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			if r.Method == "GET" {
				return
			}
			to := x.at
			if x.to != "" {
				to = x.to + r.PostFormValue("leerlingnummer")
			}
			http.Redirect(w, r, to, http.StatusSeeOther)
		}, quiet)
		send := func(addr, who, pass string, hdr ...string) int {
			return do(p, "POST", x.at, addr, "leerlingnummer="+who+"&password="+pass, append(hdr, "Content-Type", formType, "Referer", "http://example.com"+x.at)...).Code
		}
		for range 3 {
			for i, home := range homes {
				send(home, fmt.Sprint("ann", string(rune('a'+i))), "right"+home)
			}
			c.advance(2 * time.Minute)
		}
		for n := range 100 {
			jar := cookies(p, visitor)
			do(p, "GET", x.at, visitor, "", "Cookie", jar)
			if code := send(visitor, "pupil"+strings.Repeat("x", n%20), fmt.Sprint("secret", n), "Cookie", jar); code != 303 {
				t.Fatalf("%s: pupil %d: %d", name, n, code)
			}
			c.advance(3 * time.Second)
		}
		if n := guesses(c, func(n int) int { return send(attacker, "boss", fmt.Sprint("x", n)) }); n > 60 {
			t.Errorf("%s: %d of 300 passwords", name, n)
		}
	}
}

// A made-up name in front of the real one can't pass for the page of a visitor.
func TestNameThatIsAPage(t *testing.T) {
	t.Parallel()
	p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		users := r.PostForm["user"]
		if r.PostFormValue("password") == "right" {
			http.Redirect(w, r, "/"+users[len(users)-1], http.StatusFound)
		} else {
			http.Redirect(w, r, "/start", http.StatusFound)
		}
	}, quiet)
	for range 2 {
		for i, home := range homes {
			do(p, "POST", "/login", home, fmt.Sprintf("user=person-%c&password=right", 'a'+i), "Content-Type", formType)
		}
		c.advance(2 * time.Minute)
	}
	if n := guesses(c, func(n int) int {
		return do(p, "POST", "/login", attacker, fmt.Sprintf("user=start&user=victim%d&password=x", n), "Content-Type", formType).Code
	}); n > 60 {
		t.Errorf("%d of 300 guesses", n)
	}
}

// A page for adding users or making vouchers doesn't become one for signing in
// when someone sends the same twice.
func TestSentTwiceElsewhere(t *testing.T) {
	t.Parallel()
	p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
		to := "/vouchers"
		if r.URL.Path == "/signup" {
			if to = "/welcome"; r.PostFormValue("city") == "" {
				to = "/signup"
			}
		}
		http.Redirect(w, r, to, http.StatusFound)
	}, quiet)
	send := func(at, addr, form string) int {
		return do(p, "POST", at, addr, form, "Content-Type", formType, "Referer", "http://example.com"+at).Code
	}
	for _, more := range []string{"", "&city=Rome"} { // the second time without the mistake
		for _, home := range homes {
			send("/vouchers", home, "user=guest&password=code")
			send("/signup", home, "email=ann@example.com&password=mine"+more)
		}
		c.advance(2 * time.Minute)
	}
	for n := range 60 {
		if code := send("/vouchers", visitor, fmt.Sprint("user=guest&password=code", n)); code != 302 {
			t.Fatalf("voucher %d: %d", n, code)
		}
		if code := send("/signup", visitor, fmt.Sprintf("email=teacher@example.com&password=pupil%d&city=Rome", n)); code != 302 {
			t.Fatalf("sign-up %d: %d", n, code)
		}
		c.advance(3 * time.Second)
	}
}
