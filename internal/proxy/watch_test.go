package proxy

import (
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"openwaf/internal/config"
	"openwaf/internal/events"
	"openwaf/internal/policy"
)

func watching(c *config.Config) { c.Mode = "watch" }

// logged returns what the proxy has written down.
func logged(t *testing.T, p *Proxy) (out []events.Event) {
	t.Helper()
	if err := p.Sync(); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(p.cfg.DataDir, "events", "*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		events.Read(f, func(e *events.Event) bool { out = append(out, *e); return true })
	}
	return out
}

// Every way of being refused, in the order in which one client meets them.
func misbehave(p *Proxy, body string) (codes []int) {
	send := func(method, target, addr, body string, hdr ...string) {
		codes = append(codes, do(p, method, target, addr, body, hdr...).Code)
	}
	send("GET", "/search?page=1%20or%201=1", "198.51.100.1", "") // a rule in force
	send("GET", "/.env", "198.51.100.2", "")                     // bait
	send("POST", "/comments", "198.51.100.2", body, "Content-Type", "application/x-www-form-urlencoded")
	for range 70 { // odd but harmless, until it is too fast
		send("GET", "/search?page=12345", "198.51.100.3", "")
	}
	return codes
}

func TestWatchModeRefusesNobody(t *testing.T) {
	t.Parallel()
	text := "text=" + strings.Repeat("a long comment ", 200_000) // more than is looked at
	var got []string
	app := func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			b, _ := io.ReadAll(r.Body)
			got = append(got, string(b))
		}
		shop(w, r)
	}
	p, _ := setup(t, app, quiet, watching)
	enforce(t, p, policy.Block, 1)
	for i, code := range misbehave(p, text) {
		if want := map[bool]int{true: 404, false: 200}[i == 1]; code != want {
			t.Errorf("request %d got %d", i, code)
		}
	}
	if len(got) != 1 || got[0] != text {
		t.Errorf("the app got %d bodies, not the whole one", len(got))
	}
}

func TestWatchModeLogsWhatProtectModeWouldDo(t *testing.T) {
	t.Parallel()
	var logs [2][]events.Event
	for i, tweak := range []func(*config.Config){func(*config.Config) {}, watching} {
		p, _ := setup(t, shop, quiet, tweak)
		enforce(t, p, policy.Block, 1)
		misbehave(p, "text=hi")
		logs[i] = logged(t, p)
	}
	if len(logs[0]) != len(logs[1]) || len(logs[0]) == 0 {
		t.Fatalf("%d and %d events", len(logs[0]), len(logs[1]))
	}
	refused := 0
	for i, e := range logs[0] {
		w := logs[1][i]
		if e.Action != w.Action || e.Status != w.Status || e.Stage != w.Stage || e.After != w.After || len(e.Mis) != len(w.Mis) || len(e.Fields) != len(w.Fields) {
			t.Errorf("event %d: %+v, watching %+v", i, e, w)
		}
		if e.Refused() {
			refused++
		}
		if w.Watched != w.Refused() || e.Watched {
			t.Errorf("event %d (%s): marked %t, and %t in protect mode", i, w.Action, w.Watched, e.Watched)
		}
	}
	if refused < 10 {
		t.Errorf("only %d refusals to compare", refused)
	}
}

// A visitor who would have been refused must not be given cookies or a good
// name for it, or the two modes would drift apart.
func TestWatchModePassesTheAnswerOnUntouched(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop, quiet, watching)
	enforce(t, p, policy.Block, 1)
	w := do(p, "GET", "/search?page=1%20or%201=1", attacker, "")
	if w.Code != 200 || len(w.Result().Cookies()) != 0 || w.Body.String() != "<h1>shop</h1>" {
		t.Errorf("%d %v %q", w.Code, w.Result().Cookies(), w.Body)
	}
}
