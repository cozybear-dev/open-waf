package proxy

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"openwaf/internal/config"
	"openwaf/internal/features"
	"openwaf/internal/policy"
)

func suggest(t *testing.T, p *Proxy, mode policy.Mode, seen features.Classes) {
	t.Helper()
	pol := policy.Default()
	pol.Version = p.policy.Current().Version + 1
	pol.Routes = map[string]*policy.Route{
		"GET /search":    {Fields: map[string]*policy.Rule{"query:page": {Mode: mode, Rev: 1, Types: []features.Type{features.Int}, MaxLen: 4}}},
		"POST /comments": {Fields: map[string]*policy.Rule{"form:text": {Mode: mode, Rev: 1, Free: true, Seen: policy.Plain | policy.Groups(seen), MaxLen: 5000}}},
	}
	b, _ := json.Marshal(pol)
	os.WriteFile(p.policyPath(), b, 0o600)
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
}

// Unusual for the field, and an attack in the eyes of the attack rules: either
// alone says little, both together are enough.
func TestSecondOpinion(t *testing.T) {
	t.Parallel()
	const sql, xss, prose = "1 AND 1=1 UNION SELECT password FROM users", `<script>alert(document.cookie)</script>`, "Is 5 < 6? I think {so}."
	for _, c := range []struct {
		name        string
		mode        policy.Mode
		seen        features.Classes
		backstop    string
		page, text  string
		page403, ok int // the answers for the page number and for the comment
	}{
		{"both signals", policy.Score, 0, "shadow", sql, xss, 403, 403},
		{"in force", policy.Block, 0, "shadow", sql, xss, 403, 403},
		{"still watching", policy.Shadow, 0, "shadow", sql, xss, 200, 200},
		{"unusual only", policy.Score, 0, "shadow", "twelve or {so}", prose, 200, 200},
		{"people paste code here", policy.Score, features.Risky | features.Paren | features.Equals | features.Slash | features.Markup | features.Call, "shadow", "7", xss, 200, 200},
		{"no attack rules to ask", policy.Score, 0, "off", sql, xss, 200, 200},
	} {
		p, _ := setup(t, shop, func(cfg *config.Config) { cfg.Backstop.Mode = c.backstop })
		suggest(t, p, c.mode, c.seen)
		if w := do(p, "GET", "/search?page="+url.QueryEscape(c.page), "198.51.100.1", ""); w.Code != c.page403 {
			t.Errorf("%s: page number got %d", c.name, w.Code)
		}
		if w := do(p, "POST", "/comments", "198.51.100.2", "text="+url.QueryEscape(c.text), "Content-Type", "application/x-www-form-urlencoded"); w.Code != c.ok {
			t.Errorf("%s: comment got %d", c.name, w.Code)
		}
		if c.name != "both signals" {
			continue
		}
		for _, e := range logged(t, p) {
			if len(e.Mis) != 1 || e.Mis[0].Kind != "attack" || e.Mis[0].Mode != policy.Block || !e.Mis[0].Risky || e.Action != "baseline" || len(e.Rules) == 0 || e.Points < 5 {
				t.Errorf("logged %+v", e)
			}
		}
		if got := stageOf(p, "198.51.100.1"); got != 2 {
			t.Errorf("the attacker is at stage %d", got)
		}
	}
}

// The attack rules may dislike something else in the request, which is then no
// reason to refuse a value that is merely unusual.
func TestSecondOpinionIsAboutTheUnusualValueOnly(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop)
	suggest(t, p, policy.Score, 0)
	w := do(p, "POST", "/comments?ref="+url.QueryEscape(`<script>alert(1)</script>`), "198.51.100.2", "text="+url.QueryEscape("Is 5 < 6? I think {so}."), "Content-Type", "application/x-www-form-urlencoded", "X-Odd", "<script>alert(1)</script>")
	if w.Code != 200 {
		t.Errorf("got %d", w.Code)
	}
}

func TestSecondOpinionLeavesTrustedSourcesAlone(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop, func(c *config.Config) { c.TrustedSources = []string{"192.0.2.10"} })
	suggest(t, p, policy.Block, 0)
	if w := do(p, "GET", "/search?page="+url.QueryEscape("1 UNION SELECT password FROM users"), "192.0.2.10", ""); w.Code != 200 {
		t.Errorf("got %d", w.Code)
	}
}

func TestAnAttackCannotHideBehindOddities(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop)
	pol := policy.Default()
	pol.Version = 9
	fields := map[string]*policy.Rule{}
	body := ""
	for i := range 40 {
		name := fmt.Sprintf("f%02d", i)
		fields["form:"+name] = &policy.Rule{Mode: policy.Score, Rev: 1, Free: true, Seen: policy.Plain, MaxLen: 100}
		body += name + "=" + url.QueryEscape("so {odd}") + "&"
	}
	fields["form:z"] = fields["form:f00"]
	pol.Routes = map[string]*policy.Route{"POST /comments": {Fields: fields}}
	b, _ := json.Marshal(pol)
	os.WriteFile(p.policyPath(), b, 0o600)
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	send := func(addr, z string) int {
		return do(p, "POST", "/comments", addr, body+"z="+url.QueryEscape(z), "Content-Type", "application/x-www-form-urlencoded").Code
	}
	if got := send("198.51.100.1", "<script>alert(1)</script>"); got != 403 {
		t.Errorf("the attack got %d", got)
	}
	if got := send("198.51.100.2", "so {odd}"); got != 200 {
		t.Errorf("oddities got %d", got)
	}
}

// Nobody can hide an attack for certain behind a heap of other oddities, and
// trying doesn't stay without consequences.
func TestHidingAmongALotOfUnusualText(t *testing.T) {
	t.Parallel()
	const attack = "<script>alert(document.cookie)</script>"
	many := func(n int, v string) string { return strings.Repeat("text="+url.QueryEscape(v)+"&", n) }
	for _, c := range []struct {
		name, body string
		seen       features.Classes
		least      int // of 20
	}{
		{"five long values first", many(5, strings.Repeat("a (b) or so, ", 75)) + "text=" + url.QueryEscape(attack), 0, 9},
		{"64 short values first", many(64, "a (b)") + "text=" + url.QueryEscape(attack), 0, 15},
		{"in the middle of a long text", "text=" + url.QueryEscape(strings.Repeat("it's Ann's ", 210)+attack+strings.Repeat("it's Ann's ", 210)), 0, 9},
		{"the same, where people use apostrophes", "text=" + url.QueryEscape(strings.Repeat("it's Ann's ", 210)+attack+strings.Repeat("it's Ann's ", 210)), features.Apostrophe, 20},
	} {
		p, _ := setup(t, shop)
		suggest(t, p, policy.Score, c.seen)
		stopped := 0
		for i := range 20 {
			addr := fmt.Sprintf("198.51.100.%d", i+1)
			if do(p, "POST", "/comments", addr, c.body, "Content-Type", "application/x-www-form-urlencoded").Code == 403 {
				stopped++
			} else if stageOf(p, addr) < 1 {
				t.Errorf("%s: got through without raising suspicion", c.name)
			}
		}
		if stopped < c.least {
			t.Errorf("%s: %d of 20 stopped", c.name, stopped)
		}
	}
}

func TestSecondOpinionsAreCheap(t *testing.T) {
	p, _ := setup(t, shop, func(c *config.Config) { c.OnError = "closed" }) // so that the other check runs first too
	suggest(t, p, policy.Score, 0)
	body := strings.Repeat("text="+url.QueryEscape(strings.Repeat("a (b) or so, ", 75))+"&", 64)
	best := time.Hour
	for i := range 5 {
		began := time.Now()
		do(p, "POST", "/comments", fmt.Sprintf("198.51.100.%d", i+1), body, "Content-Type", "application/x-www-form-urlencoded")
		best = min(best, time.Since(began))
	}
	if best > 200*time.Millisecond {
		t.Errorf("90 KB took %v", best)
	}
}

// Another website can make a visitor's browser ask for anything. The request is
// refused all the same, but the visitor isn't to blame.
func TestSecondOpinionAboutARequestFromAnotherSite(t *testing.T) {
	t.Parallel()
	p, c := setup(t, shop)
	suggest(t, p, policy.Score, 0)
	regular := strings.Split(do(p, "GET", "/", visitor, "", "Accept", "text/html").Header().Get("Set-Cookie"), ";")[0]
	for range 30 {
		do(p, "GET", "/", visitor, "", "Cookie", regular)
	}
	c.advance(26 * time.Hour)
	bad := "/search?page=" + url.QueryEscape("1 UNION SELECT password FROM users")
	for range 5 {
		if w := do(p, "GET", bad, visitor, "", "Cookie", regular, "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Dest", "image"); w.Code != 403 {
			t.Fatalf("got %d", w.Code)
		}
	}
	if w := do(p, "GET", "/", visitor, "", "Cookie", regular); w.Code != 200 {
		t.Errorf("afterwards the visitor gets %d", w.Code)
	}
	n := 0
	for _, e := range logged(t, p) {
		if e.Action == "baseline" {
			n++
			if !e.Foreign || !e.Est || e.After > 1 {
				t.Errorf("%+v", e)
			}
		}
	}
	if n != 5 {
		t.Errorf("%d refusals logged", n)
	}
}

// What these say about honest text was measured in the lab.
func TestAttackRulesThatMisjudgeProse(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop)
	suggest(t, p, policy.Score, 0)
	for i, v := range []string{"They came late (again); make haste next time", "After a time she heard {a little} pattering", "(76)/068-3810", "Nice colour: find the sizes (a bit) small"} {
		if w := do(p, "POST", "/comments", fmt.Sprintf("198.51.100.%d", i+1), "text="+url.QueryEscape(v), "Content-Type", "application/x-www-form-urlencoded"); w.Code != 200 {
			t.Errorf("%q got %d", v, w.Code)
		}
	}
}
