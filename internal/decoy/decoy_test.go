package decoy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"openwaf/internal/policy"
)

var pol = &policy.Policy{Decoys: []string{"/.env", "/wp-login.php"}, DecoyCookie: "acl_role"}

func start(t *testing.T, app http.HandlerFunc) *Set {
	t.Helper()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	s := New(u, http.DefaultTransport)
	s.Probe(context.Background(), pol.Decoys)
	return s
}

// caught asks the app as a visitor would and reports whether that counts.
func caught(s *Set, app http.HandlerFunc, method, path string, hdr ...string) bool {
	r := httptest.NewRequest(method, "http://shop.example"+path, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Add(hdr[i], hdr[i+1])
	}
	at := s.Path(r)
	if at == "" {
		return false
	}
	w := httptest.NewRecorder()
	app(w, r)
	res := w.Result()
	res.Request = r
	before := w.Body.String()
	ok := s.Confirms(at, res)
	if after, _ := io.ReadAll(res.Body); string(after) != before {
		panic("the answer was changed by looking at it")
	}
	return ok
}

func TestOnlyMissingPathsCount(t *testing.T) {
	app := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wp-login.php" {
			fmt.Fprint(w, "log in")
			return
		}
		http.NotFound(w, r)
	}
	s := start(t, app)
	for _, p := range []string{"/.env", "/.ENV", "//.env"} {
		if !caught(s, app, "GET", p) {
			t.Errorf("%s should count", p)
		}
	}
	if caught(s, app, "GET", "/wp-login.php") || caught(s, app, "GET", "/") || caught(s, app, "GET", "/nope") {
		t.Error("only bait the app doesn't have should count")
	}
}

// The probe can't know the public hostname, so the app's answer to the visitor
// is what decides.
func TestAppsRoutedByHostname(t *testing.T) {
	for _, stranger := range []int{404, 400, 421} {
		app := func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Host != "shop.example":
				w.WriteHeader(stranger)
			case r.URL.Path == "/wp-login.php":
				fmt.Fprint(w, "log in")
			default:
				http.NotFound(w, r)
			}
		}
		s := start(t, app)
		if caught(s, app, "GET", "/wp-login.php") {
			t.Errorf("probe answered %d: the owner's login page counted as bait", stranger)
		}
		if !caught(s, app, "GET", "/.env") {
			t.Errorf("probe answered %d: /.env should still count", stranger)
		}
	}
}

func TestAPageThatDropsOutDuringADeployment(t *testing.T) {
	up := true
	app := func(w http.ResponseWriter, r *http.Request) {
		if up && r.URL.Path == "/wp-login.php" {
			fmt.Fprint(w, "log in")
			return
		}
		http.NotFound(w, r)
	}
	s := start(t, app)
	up = false
	if caught(s, app, "GET", "/wp-login.php") {
		t.Error("a page known to be real must not become bait")
	}
}

func TestSinglePageApp(t *testing.T) {
	app := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/wp-login.php" {
			fmt.Fprint(w, "<h1>A real page that is clearly different from the shell of the app</h1>")
			return
		}
		fmt.Fprintf(w, "<html><script nonce=%d></script>app shell %s</html>", time.Now().UnixNano(), r.URL.Path)
	}
	s := start(t, app)
	if !caught(s, app, "GET", "/.env") {
		t.Error("the shell every unknown path gets means it isn't there")
	}
	if caught(s, app, "GET", "/wp-login.php") {
		t.Error("a page with its own content is real")
	}
}

func TestLoginWall(t *testing.T) {
	app := func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+r.Host+"/login?next="+r.URL.Path, http.StatusFound)
	}
	s := start(t, app)
	if !caught(s, app, "GET", "/.env") {
		t.Error("nobody has a reason to open a hidden file")
	}
	if caught(s, app, "GET", "/wp-login.php") {
		t.Error("behind a login wall this page may well exist")
	}
}

func TestAFailingAppProvesNothing(t *testing.T) {
	app := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }
	if caught(start(t, app), app, "GET", "/.env") {
		t.Error("503 says nothing about the path")
	}
	u, _ := url.Parse("http://127.0.0.1:1")
	if New(u, http.DefaultTransport).Probe(context.Background(), pol.Decoys) == nil {
		t.Error("an unreachable app should be reported, so the probe is retried")
	}
}

func TestOtherSitesCannotTripDecoys(t *testing.T) {
	s := start(t, http.NotFound)
	for _, h := range [][]string{
		{"Sec-Fetch-Site", "cross-site"}, {"Sec-Purpose", "prefetch;prerender"}, {"Purpose", "prefetch"},
		{"Sec-Fetch-Dest", "image"}, {"Sec-Fetch-Dest", "iframe"},
		// Browsers leave Sec-Fetch out on plain HTTP sites.
		{"Accept", "image/avif,image/webp,*/*;q=0.8"}, {"Referer", "http://evil.example/page"},
	} {
		if caught(s, http.NotFound, "GET", "/.env", h...) {
			t.Errorf("%v should not count", h)
		}
	}
	for _, h := range [][]string{
		{"Sec-Fetch-Site", "none", "Sec-Fetch-Dest", "document"}, {"Referer", "http://shop.example/"}, {},
	} {
		if !caught(s, http.NotFound, "GET", "/.env", h...) {
			t.Errorf("%v should count", h)
		}
	}
}

func TestDecoyCookie(t *testing.T) {
	s := start(t, http.NotFound)
	tampered := func(cookie string) bool {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Cookie", cookie)
		return s.CookieChanged(r, pol)
	}
	for cookie, want := range map[string]bool{
		"acl_role=user": false, `acl_role="user"`: false, "other=1": false,
		"acl_role=admin": true, "acl_role=": true, `acl_role=a\b`: true,
		"acl_role=admin; acl_role=user": false, // a sibling site can add a cookie, not remove ours
	} {
		if tampered(cookie) != want {
			t.Errorf("%s: want %t", cookie, want)
		}
	}
	s.DisableCookie()
	if tampered("acl_role=admin") {
		t.Error("the app owns this name, so it proves nothing")
	}
}

type dns struct{ names, hosts map[string][]string }

func (d dns) LookupAddr(_ context.Context, a string) ([]string, error) {
	if n := d.names[a]; n != nil {
		return n, nil
	}
	return nil, errors.New("none")
}

func (d dns) LookupHost(_ context.Context, h string) ([]string, error) {
	return d.hosts[strings.TrimSuffix(h, ".")], nil
}

func TestCrawlers(t *testing.T) {
	d := dns{
		names: map[string][]string{
			"66.249.66.1": {"crawl-66-249-66-1.googlebot.com."}, "6.6.6.6": {"crawl.googlebot.com."}, "7.7.7.7": {"googlebot.com.evil.example."},
		},
		hosts: map[string][]string{
			"crawl-66-249-66-1.googlebot.com": {"66.249.66.1"}, "crawl.googlebot.com": {"66.249.66.2"}, "googlebot.com.evil.example": {"7.7.7.7"},
		},
	}
	ua := "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	for ip, want := range map[string]bool{"66.249.66.1": true, "6.6.6.6": false, "7.7.7.7": false, "8.8.8.8": false} {
		if got := VerifyCrawler(context.Background(), d, ip, CrawlerDomains(ua)); got != want {
			t.Errorf("%s: %t", ip, got)
		}
	}
	if CrawlerDomains("Mozilla/5.0 Firefox/140") != nil {
		t.Error("an ordinary browser doesn't claim to be a crawler")
	}
}
