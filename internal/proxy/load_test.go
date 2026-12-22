package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"openwaf/internal/features"
	"openwaf/internal/policy"
)

// TestLoad measures the delay openwaf adds, over real connections, to an app
// that answers at once: first the delay at a steady 200 requests a second, then
// how many it can handle flat out. It takes about 15 seconds, so it only runs on
// request:
//
//	OPENWAF_LOAD=1 go test ./internal/proxy -run TestLoad -v
func TestLoad(t *testing.T) {
	if os.Getenv("OPENWAF_LOAD") == "" {
		t.Skip("set OPENWAF_LOAD=1 to measure speed")
	}
	app := func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, "ok")
	}
	direct := httptest.NewServer(http.HandlerFunc(app))
	defer direct.Close()
	p, _ := setup(t, app)
	suggest(t, p, policy.Score, features.Apostrophe)
	front := httptest.NewServer(p)
	defer front.Close()

	comment := "text=" + strings.Repeat("It%27s+an+ordinary+comment%2C+really.+", 27)
	for _, c := range []struct{ name, method, path, body string }{
		{"page view", "GET", "/product/1841?page=2&sort=price", ""},
		{"1 KB comment", "POST", "/comments", comment},
		{"1 KB, unusual", "POST", "/comments", strings.ReplaceAll(comment, "ordinary", "%7Bodd%7D")}, // gets a second opinion
	} {
		for _, s := range []struct{ who, url string }{{"direct", direct.URL}, {"openwaf", front.URL}} {
			next := func() *http.Request {
				r, _ := http.NewRequest(c.method, s.url+c.path, strings.NewReader(c.body))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/143.0 Safari/537.36")
				return r
			}
			took := load(t, 4, 2*time.Second, 20*time.Millisecond, next)
			most := len(load(t, 16, time.Second, 0, next))
			ms := func(q float64) float64 { return took[int(q*float64(len(took)))].Seconds() * 1000 }
			t.Logf("%-14s %-8s median %.2f ms, 99th percentile %.2f ms, at most %d requests/s", c.name, s.who, ms(.5), ms(.99), most)
		}
	}
}

func load(t *testing.T, clients int, d, every time.Duration, next func() *http.Request) []time.Duration {
	var mu sync.Mutex
	var all []time.Duration
	var wg sync.WaitGroup
	tr := &http.Transport{MaxIdleConnsPerHost: clients}
	defer tr.CloseIdleConnections()
	for end := time.Now().Add(d); clients > 0; clients-- {
		wg.Go(func() {
			var mine []time.Duration
			for time.Now().Before(end) {
				at := time.Now()
				res, err := tr.RoundTrip(next())
				if err != nil {
					t.Error(err)
					return
				}
				io.Copy(io.Discard, res.Body)
				res.Body.Close()
				if res.StatusCode != 200 {
					t.Error(res.Status)
					return
				}
				mine = append(mine, time.Since(at))
				time.Sleep(every - time.Since(at))
			}
			mu.Lock()
			all = append(all, mine...)
			mu.Unlock()
		})
	}
	wg.Wait()
	slices.Sort(all)
	return all
}
