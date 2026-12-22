package proxy

import (
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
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
	var logs [2][]string
	for i, tweak := range []func(*config.Config){func(*config.Config) {}, watching} {
		p, _ := setup(t, shop, quiet, tweak)
		enforce(t, p, policy.Block, 1)
		misbehave(p, "text=hi")
		refused := 0
		for _, e := range logged(t, p) {
			if e.Refused() {
				refused++
			}
			if e.Watched != (e.Refused() && i == 1) {
				t.Errorf("%s %s (%s) is marked %t", e.Method, e.Route, e.Action, e.Watched)
			}
			logs[i] = append(logs[i], fmt.Sprint(e.Method, e.Route, e.Action, e.Status, e.Stage, e.After, e.Reasons, len(e.Mis), len(e.Fields)))
		}
		if refused < 10 {
			t.Errorf("only %d refusals to compare", refused)
		}
		slices.Sort(logs[i]) // they are written in any order
	}
	if !slices.Equal(logs[0], logs[1]) {
		t.Errorf("protecting: %q\nwatching: %q", logs[0], logs[1])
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

// Someone who would have been blocked never noticed, and kept going. That must
// not catch up with them on the day openwaf starts to protect.
func TestFromWatchingToProtecting(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	start := func(mode string) *Proxy {
		p, _ := setup(t, shop, quiet, func(c *config.Config) { c.Mode, c.DataDir = mode, dir })
		return p
	}
	p := start("watch")
	enforce(t, p, policy.Block, 1)
	for range 20 {
		do(p, "GET", "/search?page=1%20or%201=1", attacker, "")
	}
	if s := stageOf(p, attacker); s < 4 {
		t.Fatalf("setup: stage %d", s)
	}
	p.Close()
	for i := range 2 {
		p = start("protect")
		if w := do(p, "GET", "/", attacker, ""); (w.Code == 200) != (i == 0) {
			t.Errorf("start %d: got %d", i, w.Code)
		}
		for range 20 { // from now on it is for real
			do(p, "GET", "/search?page=1%20or%201=1", attacker, "")
		}
		p.Close()
	}
}
