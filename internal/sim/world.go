package sim

import (
	"context"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"

	"openwaf/internal/config"
	"openwaf/internal/proxy"
	"openwaf/internal/tuner"
)

// World is an app, the proxy in front of it and a clock.
type World struct {
	Config *config.Config
	Proxy  *proxy.Proxy
	Tuner  *tuner.Tuner
	app    *httptest.Server // if it is ours

	mu  sync.Mutex
	now time.Time
}

// NewWorld is a world with the small shop in it.
func NewWorld(dataDir string, tweak func(*config.Config)) (*World, error) {
	app := httptest.NewServer(Shop())
	w, err := NewWorldFor(app.URL, dataDir, tweak)
	if err != nil {
		app.Close()
		return nil, err
	}
	w.app = app
	return w, nil
}

// NewWorldFor puts the proxy in front of any app.
func NewWorldFor(upstream, dataDir string, tweak func(*config.Config)) (*World, error) {
	w := &World{now: time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)}
	w.Config = config.Default()
	w.Config.Upstream, w.Config.DataDir = upstream, dataDir
	if tweak != nil {
		tweak(w.Config)
	}
	if err := w.Config.Validate(); err != nil {
		return nil, err
	}
	var err error
	if w.Proxy, err = proxy.New(w.Config, w.Now); err != nil {
		return nil, err
	}
	if w.Tuner, err = tuner.New(w.Config, w.Now); err != nil {
		return nil, err
	}
	return w, w.Proxy.Probe(context.Background())
}

// Step lets time pass and has the tuner work through what happened.
func (w *World) Step(d time.Duration) error {
	if err := w.Pass(d); err != nil {
		return err
	}
	if err := w.Tuner.Step(); err != nil {
		return err
	}
	if err := w.Proxy.Reload(); err != nil {
		return err
	}
	return w.Proxy.Probe(context.Background()) // as the proxy does after a new policy
}

// Pass lets time pass without the tuner.
func (w *World) Pass(d time.Duration) error {
	if err := w.Proxy.Sync(); err != nil {
		return err
	}
	w.Advance(d)
	return w.Proxy.Sync()
}

// Crowd runs fn for each of n visitors, several at a time.
func Crowd(n int, fn func(i int)) {
	var wg sync.WaitGroup
	const workers = 8
	for g := range workers {
		wg.Go(func() {
			for i := g; i < n; i += workers {
				fn(i)
			}
		})
	}
	wg.Wait()
}

func (w *World) Close() {
	w.Proxy.Close()
	if w.app != nil {
		w.app.Close()
	}
}

func (w *World) Now() time.Time          { w.mu.Lock(); defer w.mu.Unlock(); return w.now }
func (w *World) Advance(d time.Duration) { w.mu.Lock(); w.now = w.now.Add(d); w.mu.Unlock() }

// Visitor is a browser, or a script when Cookies is false.
type Visitor struct {
	Addr    string
	Cookies bool
	jar     map[string]string
	w       *World
}

func (w *World) Visitor(addr string, cookies bool) *Visitor {
	return &Visitor{Addr: addr, Cookies: cookies, jar: map[string]string{}, w: w}
}

// Do sends a request and returns the status.
func (v *Visitor) Do(method, target, contentType, body string, hdr ...string) int {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if body == "" {
		r.Body, r.ContentLength = http.NoBody, 0
	}
	r.RemoteAddr = v.Addr + ":40000"
	r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/143.0 Safari/537.36")
	r.Header.Set("Accept", "text/html,application/json")
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	for k, val := range v.jar {
		r.AddCookie(&http.Cookie{Name: k, Value: val})
	}
	rec := httptest.NewRecorder()
	v.w.Proxy.ServeHTTP(rec, r)
	if v.Cookies {
		for _, c := range rec.Result().Cookies() {
			v.jar[c.Name] = c.Value
		}
	}
	return rec.Code
}

func (v *Visitor) Get(target string, hdr ...string) int { return v.Do("GET", target, "", "", hdr...) }

func (v *Visitor) Post(target string, kv ...string) int {
	f := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		f.Set(kv[i], kv[i+1])
	}
	return v.Do("POST", target, "application/x-www-form-urlencoded", f.Encode())
}

var (
	names    = []string{"Mary O'Brien", "Zoë Müller", "Jean-Luc d'Arc", "李小龙", "Anne Smith-Jones", "Sam", "María José Núñez"}
	searches = []string{"red shoes", "lamp 40w", "kids' coats", "c++ book", "50% off", "salt & pepper", "size 10-12", "what's new?"}
	comments = []string{
		"Great product, arrived on time! Would buy again.",
		"It's OK; the colour isn't quite what I'd expected (more \"teal\" than blue), but the kids love it.",
		"Tried to select a size from the drop-down, and the order was updated twice. Support fixed it -- thanks!",
		"Works with my setup: <3 it. 10/10 & cheaper than the $80 one.\n\nPros:\n- light\n- quiet\nCons:\n- none",
		"See https://example.com/review?id=12&lang=en for photos.",
	}
)

// Shopping is one ordinary visit. It returns every status the visitor saw.
func (v *Visitor) Shopping(rng *rand.Rand) []int {
	pick := func(s []string) string { return s[rng.IntN(len(s))] }
	seen := []int{
		v.Get("/"),
		v.Get("/search?" + url.Values{"q": {pick(searches)}}.Encode()),
		v.Get("/product/" + pick([]string{"1", "22", "1841"})),
		v.Do("POST", "/api/cart", "application/json", `{"items":[{"id":1841,"qty":2}],"note":"Leave it at the neighbour's, please"}`),
	}
	if rng.IntN(2) == 0 {
		seen = append(seen, v.Post("/login", "email", "someone@example.com", "password", "wrong'--pass"), v.Post("/login", "email", "someone@example.com", "password", "right"))
	}
	if rng.IntN(3) == 0 {
		seen = append(seen, v.Post("/account", "name", pick(names), "address", "10 St. John's Rd, Flat #4"), v.Post("/comments", "text", pick(comments)))
	}
	return append(seen, v.Get("/missing-page"))
}
