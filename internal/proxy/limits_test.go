package proxy

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"openwaf/internal/config"
	"openwaf/internal/limits"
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

var signInPages = []string{"/form", "/page", "/login", "/session", "/embedded", "/api/login", "/basic"}

func TestStuffingIsStopped(t *testing.T) {
	t.Parallel()
	for _, at := range signInPages {
		p, c := setup(t, signInApp, quiet)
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
