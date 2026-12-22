package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"openwaf/internal/backstop"
	"openwaf/internal/clients"
	"openwaf/internal/config"
	"openwaf/internal/events"
	"openwaf/internal/request"
)

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	os.Exit(m.Run())
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func setup(t testing.TB, app http.HandlerFunc, tweak ...func(*config.Config)) (*Proxy, *clock) {
	t.Helper()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)
	cfg := config.Default()
	cfg.Upstream, cfg.DataDir = srv.URL, t.TempDir()
	for _, f := range tweak {
		f(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)}
	p, err := New(cfg, c.now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	p.Probe(context.Background())
	return p, c
}

func do(p http.Handler, method, target, addr, body string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if body == "" {
		r.Body, r.ContentLength = http.NoBody, 0
	}
	r.RemoteAddr = addr + ":1234"
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Add(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	return w
}

// shop answers known paths and 404s the rest.
func shop(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/", "/search", "/comments", "/login":
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<h1>shop</h1>")
	default:
		http.NotFound(w, r)
	}
}

const attacker, visitor = "198.51.100.7", "192.0.2.10"

var reRef = regexp.MustCompile(`OW-[A-Z2-7]{16}`)

func TestPassesRequestsThroughUnchanged(t *testing.T) {
	t.Parallel()
	big := strings.Repeat("0123456789", 300_000)
	type seen struct {
		method, uri, host, cookie, custom, xff, proto, xhost string
		sum                                                  [32]byte
	}
	var got seen
	p, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() == "openwaf-probe" {
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		got = seen{r.Method, r.RequestURI, r.Host, r.Header.Get("Cookie"), r.Header.Get("X-Custom"),
			strings.Join(r.Header.Values("X-Forwarded-For"), "|"), r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Forwarded-Host"), sha256.Sum256(b)}
		w.Header().Set("X-App", "yes")
		w.WriteHeader(http.StatusTeapot)
		io.WriteString(w, "tea")
	})
	for _, body := range []string{big, `{"broken":`} {
		w := do(p, "PUT", "http://shop.example/a%2Fb/c?x=1;y=%zz&z=%27", visitor, body,
			"Content-Type", "application/json", "X-Custom", "1", "Cookie", "sid=abc; __ow_id=junk; acl_role=user; theme=dark",
			"X-Forwarded-For", "6.6.6.6", "X-Forwarded-Host", "evil", "X-Forwarded-Proto", "gopher")
		want := seen{"PUT", "/a%2Fb/c?x=1;y=%zz&z=%27", "shop.example", "sid=abc; acl_role=user; theme=dark", "1", visitor, "http", "shop.example", sha256.Sum256([]byte(body))}
		if got != want {
			t.Errorf("app saw\n%+v, want\n%+v", got, want)
		}
		if w.Code != 418 || w.Body.String() != "tea" || w.Header().Get("X-App") != "yes" {
			t.Errorf("client saw %d %q", w.Code, w.Body)
		}
	}
}

func TestDecoyThenBlock(t *testing.T) {
	t.Parallel()
	p, c := setup(t, shop)
	if w := do(p, "GET", "/", attacker, ""); w.Code != 200 {
		t.Fatalf("first page: %d", w.Code)
	}
	if w := do(p, "GET", "/server-status", attacker, ""); w.Code != 404 { // one without a made-up file
		t.Fatalf("decoy: %d, want an ordinary 404", w.Code)
	}
	w := do(p, "GET", "/", attacker, "", "Accept", "text/html")
	ref := reRef.FindString(w.Body.String())
	if w.Code != 403 || ref == "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("after decoy: %d %q", w.Code, w.Body)
	}
	p.Sync()
	e, err := events.Find(filepath.Join(p.cfg.DataDir, "events"), ref)
	if err != nil || e.Action != "block" || e.Stage != 4 || !strings.Contains(strings.Join(e.Reasons, " "), "decoy:/server-status") {
		t.Fatalf("%+v %v", e, err)
	}
	if w := do(p, "GET", "/", visitor, ""); w.Code != 200 {
		t.Error("someone else was blocked")
	}
	c.advance(11 * time.Minute)
	if w := do(p, "GET", "/", attacker, ""); w.Code != 200 {
		t.Errorf("after the block ends: %d", w.Code)
	}
}

func TestBlockPageMatchesWhatWasAskedFor(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop)
	do(p, "GET", "/.env", attacker, "")
	for accept, want := range map[string]string{"application/json": "application/json", "text/html,*/*": "text/html", "": "text/plain"} {
		if ct := do(p, "GET", "/", attacker, "", "Accept", accept).Header().Get("Content-Type"); !strings.HasPrefix(ct, want) {
			t.Errorf("Accept %q got %q", accept, ct)
		}
	}
}

// cookies visits a page and returns the cookies as a browser would send them.
func cookies(p *Proxy, addr string) string {
	var out []string
	for _, ck := range do(p, "GET", "/", addr, "").Result().Cookies() {
		out = append(out, ck.Name+"="+ck.Value)
	}
	return strings.Join(out, "; ")
}

func TestChangedDecoyCookieIsALongBlock(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop)
	changed := strings.Replace(cookies(p, attacker), "acl_role=user", "acl_role=admin", 1)
	if w := do(p, "GET", "/", attacker, "", "Cookie", changed); w.Code != 403 {
		t.Fatalf("%d", w.Code)
	}
	if s := p.tracker.Snapshot(p.now()); s[0].Stage != 5 {
		t.Fatalf("%+v", s)
	}
}

const sqli = "/search?q=1%27%20OR%20%271%27=%271%27%20--%20"

func TestBackstopNeverBlocksByItself(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop)
	for i := range 100 {
		if w := do(p, "GET", sqli, attacker, ""); w.Code != 200 {
			t.Fatalf("shadow, request %d: %d", i, w.Code)
		}
	}
	p.Sync()
	if s := p.tracker.Snapshot(p.now()); len(s) != 1 || s[0].Stage != 0 || len(s[0].Reasons) != 0 {
		t.Fatalf("shadow must not raise suspicion: %+v", s)
	}

	p, _ = setup(t, shop, func(c *config.Config) { c.Backstop.Mode = "score" })
	codes := map[int]int{}
	for range 100 {
		codes[do(p, "GET", sqli, attacker, "").Code]++
	}
	s := p.tracker.Snapshot(p.now())
	if len(s) != 1 || s[0].Stage != 3 {
		t.Fatalf("score mode: %+v", s)
	}
	if codes[403] == 0 {
		t.Errorf("a stage 3 client's attacks should be refused: %v", codes)
	}
	if w := do(p, "GET", "/search?q=shoes", attacker, ""); w.Code != 200 && w.Code != 429 {
		t.Errorf("a clean request at stage 3 should pass: %d", w.Code)
	}
}

func TestSlowStage(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop)
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = attacker + ":1"
	p.tracker.Charge(p.ids.Identify(r, p.now()), clients.Evidence{Kind: "test", Points: 20}, p.now())
	codes := map[int]int{}
	var last *httptest.ResponseRecorder
	for range 80 {
		last = do(p, "GET", "/", attacker, "")
		codes[last.Code]++
	}
	if codes[200] != 60 || codes[429] != 20 || last.Header().Get("Retry-After") == "" {
		t.Fatalf("%v", codes)
	}
}

func TestCookiesAreOnlySetWhereSafe(t *testing.T) {
	t.Parallel()
	cc := ""
	p, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
		if cc != "" {
			w.Header().Set("Cache-Control", cc)
		}
		w.Header().Set("Content-Type", r.URL.Query().Get("ct"))
	})
	for _, c := range []struct {
		cc, ct string
		want   int
	}{
		{"", "text/html", 2}, {"no-store", "text/html", 2}, {"private, max-age=5", "application/json", 1},
		{"max-age=600", "text/html", 2}, {"public, max-age=60", "text/html", 0}, {"public, max-age=0", "text/html", 2}, {"public, no-cache", "text/html", 2},
		{"public, max-age=0, s-maxage=60", "text/html", 0}, {"s-maxage=60", "text/html", 0}, {"", "image/png", 0},
	} {
		cc = c.cc
		w := do(p, "GET", "/?ct="+c.ct, visitor, "")
		if n := len(w.Result().Cookies()); n != c.want {
			t.Errorf("%q %s: %d cookies, want %d", c.cc, c.ct, n, c.want)
		}
		if got := w.Header().Get("Cache-Control"); c.want > 0 && !strings.Contains(got, "private") && !strings.Contains(got, "no-store") {
			t.Errorf("%q: a page carrying one visitor's cookie is still marked %q", c.cc, got)
		} else if c.want == 0 && got != c.cc {
			t.Errorf("%q was changed to %q for no reason", c.cc, got)
		}
	}
	cc = ""
	first := do(p, "GET", "/?ct=text/html", visitor, "").Result().Cookies()
	var hdr []string
	for _, ck := range first {
		hdr = append(hdr, ck.Name+"="+ck.Value)
	}
	if n := len(do(p, "GET", "/?ct=text/html", visitor, "", "Cookie", strings.Join(hdr, "; ")).Result().Cookies()); n != 0 {
		t.Errorf("a returning visitor got %d new cookies", n)
	}
}

// editorApp has a cookie of its own that happens to have the decoy's name.
func editorApp(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	if r.URL.Path == "/login" {
		http.SetCookie(w, &http.Cookie{Name: "acl_role", Value: "editor"})
	}
	io.WriteString(w, "role: "+r.Header.Get("Cookie"))
}

func TestAppUsingTheDecoyCookieName(t *testing.T) {
	t.Parallel()
	p, c := setup(t, editorApp)
	jar := cookies(p, visitor)
	do(p, "GET", "/login", visitor, "", "Cookie", jar) // the app replaces the cookie
	jar = strings.Replace(jar, "acl_role=user", "acl_role=editor", 1)
	if w := do(p, "GET", "/", visitor, "", "Cookie", jar); w.Code != 200 || !strings.Contains(w.Body.String(), "acl_role=editor") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	p.Close()
	again, err := New(p.cfg, c.now)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if w := do(again, "GET", "/", visitor, "", "Cookie", jar); w.Code != 200 {
		t.Errorf("after a restart: %d", w.Code)
	}
}

func TestVisitorWhoAlreadyHasACookieOfThatName(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, editorApp)
	first := do(p, "GET", "/", visitor, "", "Cookie", "acl_role=editor")
	if !strings.Contains(first.Body.String(), "acl_role=editor") {
		t.Error("the app didn't get its own cookie")
	}
	jar := "acl_role=editor"
	for _, ck := range first.Result().Cookies() {
		if ck.Name == "acl_role" {
			t.Error("the app's cookie was overwritten")
		}
		jar += "; " + ck.Name + "=" + ck.Value
	}
	if w := do(p, "GET", "/", visitor, "", "Cookie", jar); w.Code != 200 {
		t.Errorf("blocked for a cookie openwaf never gave out: %d", w.Code)
	}
}

func TestOwnerOpensARealAdminPage(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "shop.example" || (r.URL.Path != "/wp-login.php" && r.URL.Path != "/") {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, "log in")
	})
	for range 3 {
		if w := do(p, "GET", "http://shop.example/wp-login.php", visitor, ""); w.Code != 200 || w.Body.String() != "log in" {
			t.Fatalf("%d %q", w.Code, w.Body)
		}
	}
}

func TestPathsArriveExactlyAsSent(t *testing.T) {
	t.Parallel()
	got := make(chan string, 1)
	p, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "openwaf-probe" {
			got <- r.RequestURI
		}
	})
	front := httptest.NewServer(p)
	defer front.Close()
	for _, path := range []string{"/files/a%2Fb|c", "/a^{b}%2f?x=|", "//double/slash", "/a/../b", "/%41", "/ok?a=1"} {
		conn, err := net.Dial("tcp", front.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", path)
		select {
		case uri := <-got:
			if uri != path {
				t.Errorf("sent %s, app got %s", path, uri)
			}
		case <-time.After(15 * time.Second):
			t.Errorf("%s never arrived", path)
		}
		conn.Close()
	}
}

func TestStalledUploadIsCutOff(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop)
	p.bodyIdle = 200 * time.Millisecond
	front := httptest.NewServer(p)
	defer front.Close()
	conn, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(conn, "POST /comments HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 1000\r\n\r\ntext=")
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || res.StatusCode != http.StatusRequestTimeout {
		t.Fatalf("%v %v", res, err)
	}
	if n := p.inspecting.Load(); n != 0 {
		t.Errorf("%d bytes still reserved", n)
	}
}

// A slow but steady upload is a phone on a bad connection.
func TestSlowSteadyUploadSurvives(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop)
	p.bodyIdle = time.Second
	front := httptest.NewServer(p)
	defer front.Close()
	pr, pw := io.Pipe()
	go func() {
		for range 8 {
			pw.Write([]byte(strings.Repeat("a", 4096)))
			time.Sleep(250 * time.Millisecond) // twice the limit in all
		}
		pw.Close()
	}()
	res, err := http.Post(front.URL+"/comments", "application/x-www-form-urlencoded", pr)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("%v %v", res, err)
	}
}

func TestInspectionMemoryIsLimited(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, func(w http.ResponseWriter, r *http.Request) { io.Copy(w, r.Body) })
	p.inspecting.Store(maxInspecting)
	if w := do(p, "POST", "/", visitor, "text=hello", "Content-Type", "application/x-www-form-urlencoded"); w.Code != 200 || w.Body.String() != "text=hello" {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
	if n := p.inspecting.Load(); n != maxInspecting {
		t.Errorf("reservation off by %d", n-maxInspecting)
	}
}

func TestCrawlerFollowingAPlantedLink(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop)
	p.dns = fakeDNS{"66.249.66.1": "crawl-1.googlebot.com."}
	for addr, want := range map[string]int{"66.249.66.1": 200, attacker: 403} {
		do(p, "GET", "/.env", addr, "", "User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1)")
		p.Sync()
		if w := do(p, "GET", "/", addr, ""); w.Code != want {
			t.Errorf("%s: %d, want %d", addr, w.Code, want)
		}
	}
}

type fakeDNS map[string]string

func (f fakeDNS) LookupAddr(_ context.Context, ip string) ([]string, error) {
	if n := f[ip]; n != "" {
		return []string{n}, nil
	}
	return nil, errors.New("none")
}

func (f fakeDNS) LookupHost(_ context.Context, host string) (out []string, _ error) {
	for ip, n := range f {
		if n == host {
			out = append(out, ip)
		}
	}
	return
}

func TestBehindATrustedProxy(t *testing.T) {
	t.Parallel()
	var proto, host, xff string
	p, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() == "openwaf-probe" {
			return
		}
		proto, host, xff = r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Forwarded-Host"), r.Header.Get("X-Forwarded-For")
		w.Header().Set("Content-Type", "text/html")
	}, func(c *config.Config) { c.TrustedProxies = []string{"10.0.0.0/8"} })
	w := do(p, "GET", "/", "10.0.0.1", "", "X-Forwarded-For", visitor, "X-Forwarded-Proto", "https", "X-Forwarded-Host", "shop.example")
	if proto != "https" || host != "shop.example" || xff != visitor+", 10.0.0.1" {
		t.Errorf("app saw %q %q %q", proto, host, xff)
	}
	ck := w.Result().Cookies()
	if len(ck) != 2 || !ck[0].Secure || !ck[1].Secure || !ck[0].HttpOnly {
		t.Errorf("cookies on HTTPS must be secure: %+v", ck)
	}
	if ck := do(p, "GET", "/", visitor, "").Result().Cookies(); len(ck) != 2 || ck[0].Secure {
		t.Errorf("a secure cookie would be lost on plain HTTP: %+v", ck)
	}
}

func TestErrorsDoNotEarnTrust(t *testing.T) {
	t.Parallel()
	p, c := setup(t, shop)
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = attacker + ":1"
	for range 30 {
		do(p, "GET", "/nothing-here", attacker, "")
	}
	c.advance(25 * time.Hour)
	if p.tracker.Decide(p.ids.Identify(r, c.now()), c.now()).Established {
		t.Error("30 missing pages made a stranger established")
	}
}

func TestStateIsSavedWhileRunning(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop)
	p.saveEvery = 50 * time.Millisecond
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	defer func() { stop(); <-done }()
	do(p, "GET", "/.env", attacker, "")
	for end := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if l, _ := clients.ReadSnapshot(p.statePath(), p.now()); len(l) > 0 && l[0].Stage == 4 {
			return
		}
		if time.Now().After(end) {
			t.Fatal("a crash would lose the block")
		}
	}
}

func TestStreaming(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	p, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/events" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		<-release
	})
	front := httptest.NewServer(p)
	defer front.Close()
	defer close(release)
	res, err := http.Get(front.URL + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	got := make(chan string, 1)
	go func() { l, _ := bufio.NewReader(res.Body).ReadString('\n'); got <- l }()
	select {
	case l := <-got:
		if l != "data: one\n" {
			t.Fatalf("%q", l)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("event held back until the app finished")
	}
}

func TestWebSocket(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			http.NotFound(w, r)
			return
		}
		conn, rw, _ := w.(http.Hijacker).Hijack()
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		io.Copy(conn, rw)
	})
	front := httptest.NewServer(p)
	defer front.Close()
	conn, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil || res.StatusCode != 101 {
		t.Fatalf("%v %v", res, err)
	}
	io.WriteString(conn, "hello")
	buf := make([]byte, 5)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("%q %v", buf, err)
	}
}

type broken struct{ noRules }

func (broken) Check(*http.Request, *request.Parsed, string, func(int) bool) backstop.Result {
	panic("boom")
}

func TestInternalError(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop)
	p.backstop = broken{}
	if w := do(p, "POST", "/comments", visitor, "text=hi", "Content-Type", "application/x-www-form-urlencoded"); w.Code != 200 {
		t.Errorf("open: %d", w.Code)
	}
	p, _ = setup(t, shop, func(c *config.Config) { c.OnError = "closed" })
	p.backstop = broken{}
	if w := do(p, "GET", "/", visitor, ""); w.Code != 503 {
		t.Errorf("closed: %d", w.Code)
	}
}

// held is a Checker that answers only when told to.
type held struct {
	noRules
	release chan struct{}
}

func (h held) Check(*http.Request, *request.Parsed, string, func(int) bool) backstop.Result {
	<-h.release
	return backstop.Result{Rules: []int{942100}, Points: 5}
}

func TestOrdinaryVisitorsDontWaitForTheBackstop(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop, func(c *config.Config) { c.Backstop.Mode = "score" })
	h := held{release: make(chan struct{})}
	p.backstop = h
	answered := make(chan int, 1)
	go func() { answered <- do(p, "GET", "/", visitor, "").Code }()
	select {
	case code := <-answered:
		if code != 200 {
			t.Fatalf("%d", code)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the visitor had to wait")
	}
	close(h.release)
	p.Sync()
	if s := p.tracker.Snapshot(p.now()); len(s) != 1 || s[0].Stage != 1 {
		t.Errorf("a late result must still count: %+v", s)
	}
	n := 0
	list, _ := filepath.Glob(filepath.Join(p.cfg.DataDir, "events", "*"))
	for _, f := range list {
		events.Read(f, func(e *events.Event) bool {
			n++
			if len(e.Rules) != 1 || e.Points != 5 || e.Status != 200 {
				t.Errorf("event is missing the late result: %+v", e)
			}
			return true
		})
	}
	if n != 1 {
		t.Errorf("%d events, want 1", n)
	}
}

func TestSuspectsDoWaitForTheBackstop(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop, func(c *config.Config) { c.Backstop.Mode = "score" })
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = attacker + ":1"
	p.tracker.Charge(p.ids.Identify(r, p.now()), clients.Evidence{Kind: "test", Points: 28}, p.now())
	if w := do(p, "GET", sqli, attacker, ""); w.Code != 403 {
		t.Errorf("the request that takes a suspect to stage 3 should itself be refused, got %d", w.Code)
	}
}

func TestAppDown(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop, func(c *config.Config) { c.Upstream = "http://127.0.0.1:1" })
	for range 50 {
		if w := do(p, "GET", "/", visitor, ""); w.Code != 502 {
			t.Fatalf("%d", w.Code)
		}
	}
	if s := p.tracker.Snapshot(p.now()); len(s) > 0 && (s[0].Stage != 0 || len(s[0].Reasons) != 0) {
		t.Errorf("visitor charged for the app being down: %+v", s)
	}
}

func TestRestartKeepsBlocks(t *testing.T) {
	t.Parallel()
	p, c := setup(t, shop)
	do(p, "GET", "/.env", attacker, "")
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := New(p.cfg, c.now)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if w := do(again, "GET", "/", attacker, ""); w.Code != 403 {
		t.Fatalf("%d", w.Code)
	}
}

func TestNothingPersonalOnDisk(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop, func(c *config.Config) { c.Backstop.Mode = "score" })
	secrets := []string{"hunter2", "Penelope", "penelope@example.com", "sid-31337", "tok-998877", visitor, attacker, "Elm%20Street", "Elm Street", "holiday-photo"}
	do(p, "POST", "/login?ref=penelope@example.com", visitor, "user=Penelope&password=hunter2", "Content-Type", "application/x-www-form-urlencoded",
		"Cookie", "session=sid-31337", "Authorization", "Bearer tok-998877")
	do(p, "POST", "/u/penelope@example.com/Elm%20Street", visitor, `{"penelope@example.com":{"home":"Elm Street"}}`, "Content-Type", "application/json")
	do(p, "POST", "/comments", visitor, "--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"holiday-photo.png\"\r\n\r\nhunter2\r\n--x--\r\n", "Content-Type", "multipart/form-data; boundary=x")
	do(p, "GET", sqli+"Penelope", attacker, "", "User-Agent", "Penelope")
	do(p, "Penelope", "/", attacker, "", "Content-Type", "Penelope/hunter2")
	do(p, "GET", "/.env", attacker, "")
	do(p, "GET", "/", attacker, "")
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	var all bytes.Buffer
	filepath.Walk(p.cfg.DataDir, func(path string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() {
			return err
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s is %v", path, fi.Mode())
		}
		b, _ := os.ReadFile(path)
		if strings.Contains(path, ".zst") {
			z, _ := zstd.NewReader(nil)
			b, _ = z.DecodeAll(b, nil)
		}
		all.Write(b)
		return nil
	})
	if n := strings.Count(all.String(), `"ref":"OW-`); n != 7 {
		t.Errorf("%d events, want 7", n)
	}
	for _, s := range secrets {
		if strings.Contains(strings.ToLower(all.String()), strings.ToLower(s)) {
			t.Errorf("%q is on disk", s)
		}
	}
}

func TestPolicyFileIsPickedUp(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop)
	os.WriteFile(p.policyPath(), []byte(`{"version":3,"decoys":["/old-admin"]}`), 0o600) // even before Run starts
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	defer func() { stop(); <-done }()
	for deadline := time.Now().Add(4 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if do(p, "GET", "/old-admin", "203.0.113.200", "").Code == 404 && do(p, "GET", "/", "203.0.113.200", "").Code == 403 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("new decoy never became active")
		}
	}
}

func benchInspect(b *testing.B, c Checker) {
	p, _ := setup(b, shop)
	if c != nil {
		p.backstop = c
	}
	body := "text=" + strings.Repeat("An+ordinary+comment+about+shoes.+", 31)
	b.ReportAllocs()
	for b.Loop() {
		r := httptest.NewRequest("POST", "/comments", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = visitor + ":1"
		c := &call{now: p.now()}
		if v := p.examine(c, r); v != nil {
			b.Fatal(fmt.Sprint(v))
		}
		p.release(c)
	}
}

type none struct{ noRules }

func (none) Check(*http.Request, *request.Parsed, string, func(int) bool) backstop.Result {
	return backstop.Result{}
}

func BenchmarkBaselineOnly1KB(b *testing.B) { benchInspect(b, none{}) }
func BenchmarkWithBackstop1KB(b *testing.B) { benchInspect(b, nil) }
