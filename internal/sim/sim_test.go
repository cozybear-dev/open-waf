package sim

import (
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"openwaf/internal/config"
)

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	os.Exit(m.Run())
}

func world(t *testing.T, tweak func(*config.Config)) *World {
	t.Helper()
	t.Parallel()
	w, err := NewWorld(t.TempDir(), tweak)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Close)
	return w
}

func scoring(c *config.Config) { c.Backstop.Mode = "score" }

// settle turns visitors into established clients.
func settle(w *World, vs ...*Visitor) {
	for range 6 {
		for i, v := range vs {
			v.Shopping(rand.New(rand.NewPCG(uint64(i), 1)))
		}
		w.Advance(5 * time.Hour)
	}
}

func TestOrdinaryUsersAreNeverRefused(t *testing.T) {
	w := world(t, nil)
	users, workers, enough := 200, 8, 4000
	if racing {
		users, enough = 40, 800
	}
	var mu sync.Mutex
	codes := map[int]int{}
	for visit := range 6 { // twice a day for three days
		var wg sync.WaitGroup
		for g := range workers {
			wg.Go(func() {
				for u := g; u < users; u += workers {
					// A few share an address, as in an office.
					v := w.Visitor(fmt.Sprintf("10.1.%d.%d", u%4, u/4%40), u%5 != 0)
					for _, c := range v.Shopping(rand.New(rand.NewPCG(uint64(u), uint64(visit)))) {
						mu.Lock()
						codes[c]++
						mu.Unlock()
					}
				}
			})
		}
		wg.Wait()
		w.Advance(12 * time.Hour)
	}
	if codes[403]+codes[429]+codes[503] != 0 || codes[200] < enough {
		t.Fatalf("statuses: %v", codes)
	}
}

func TestScannerBehindASharedAddress(t *testing.T) {
	w := world(t, nil)
	var office []*Visitor
	for range 10 {
		office = append(office, w.Visitor("192.0.2.1", true))
	}
	settle(w, office...)
	scanner := w.Visitor("192.0.2.1", false)
	scanner.Get("/.git/config")
	scanner.Get("/.env")
	if c := scanner.Get("/"); c != 403 {
		t.Fatalf("scanner got %d", c)
	}
	for i, v := range office {
		if c := v.Get("/"); c != 200 {
			t.Errorf("colleague %d got %d", i, c)
		}
	}
}

func TestAnotherSiteEmbedsADecoy(t *testing.T) {
	w := world(t, nil)
	v := w.Visitor("192.0.2.1", true)
	for range 50 {
		v.Get("/.env", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Dest", "image", "Sec-Fetch-Mode", "no-cors")
		v.Get("/.git/config", "Accept", "image/avif,image/webp,*/*;q=0.8") // on a plain HTTP site
	}
	if c := v.Get("/"); c != 200 {
		t.Fatalf("visitor got %d", c)
	}
}

func TestNewTokenOnEveryRequest(t *testing.T) {
	w := world(t, scoring)
	bot := w.Visitor("198.51.100.1", false)
	refused := 0
	for i := range 40 {
		if bot.Get("/search?q=1%27+OR+%271%27%3D%271%27+--+", "Authorization", fmt.Sprint("Bearer made-up-", i)) == 403 {
			refused++
		}
	}
	if refused < 25 { // the first few get through while suspicion builds
		t.Fatalf("only %d of 40 attacks refused", refused)
	}
	if c := bot.Get("/product/1", "Authorization", "Bearer another"); c != 200 {
		t.Errorf("suspicion alone must not become a full block, got %d", c)
	}
}

func TestCorruptPolicyChangesNothing(t *testing.T) {
	w := world(t, nil)
	os.WriteFile(filepath.Join(w.Config.DataDir, "policy", "current.json"), []byte("{oops"), 0o600)
	v, bot := w.Visitor("192.0.2.1", true), w.Visitor("198.51.100.1", false)
	w.Proxy.Reload()
	bot.Get("/.env")
	if v.Get("/") != 200 || bot.Get("/") != 403 {
		t.Fatal("behaviour changed")
	}
}

// Real people write things that look like attacks. With scoring on, this
// measures how often that costs them something.
func TestScoringCostToOrdinaryUsers(t *testing.T) {
	w := world(t, scoring)
	total, refused := 0, 0
	for visit := range 4 {
		for u := range 60 {
			v := w.Visitor(fmt.Sprintf("10.2.0.%d", u), true)
			for _, c := range v.Shopping(rand.New(rand.NewPCG(uint64(u), uint64(visit)))) {
				total++
				if c == 403 || c == 429 {
					refused++
				}
			}
		}
		w.Advance(12 * time.Hour)
	}
	t.Logf("%d of %d ordinary requests refused with backstop.mode: score", refused, total)
	if float64(refused) > 0.001*float64(total) {
		t.Errorf("above the 0.1%% goal")
	}
}
