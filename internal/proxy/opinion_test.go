package proxy

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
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
		least      int // of 60; chance decides, so this is far below what is usual
	}{
		{"five long values first", many(5, strings.Repeat("a (b) or so, ", 75)) + "text=" + url.QueryEscape(attack), 0, 36},
		{"64 short values first", many(64, "a (b)") + "text=" + url.QueryEscape(attack), 0, 45},
		{"in the middle of a long text", "text=" + url.QueryEscape(strings.Repeat("it's Ann's ", 210)+attack+strings.Repeat("it's Ann's ", 210)), 0, 24},
		{"the same, where people use apostrophes", "text=" + url.QueryEscape(strings.Repeat("it's Ann's ", 210)+attack+strings.Repeat("it's Ann's ", 210)), features.Apostrophe, 60},
	} {
		p, _ := setup(t, shop)
		suggest(t, p, policy.Score, c.seen)
		stopped := 0
		for i := range 60 {
			addr := fmt.Sprintf("198.51.100.%d", i+1)
			if do(p, "POST", "/comments", addr, c.body, "Content-Type", "application/x-www-form-urlencoded").Code == 403 {
				stopped++
			} else if stageOf(p, addr) < 1 {
				t.Errorf("%s: got through without raising suspicion", c.name)
			}
		}
		if stopped < c.least {
			t.Errorf("%s: %d of 60 stopped", c.name, stopped)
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
	if best > 200*time.Millisecond*slowdown {
		t.Errorf("90 KB took %v", best)
	}
}

// regular makes someone established, and returns their cookie.
func regular(p *Proxy, c *clock, addr string) string {
	cookie := strings.Split(do(p, "GET", "/", addr, "", "Accept", "text/html").Header().Get("Set-Cookie"), ";")[0]
	for range 30 {
		do(p, "GET", "/", addr, "", "Cookie", cookie)
	}
	c.advance(26 * time.Hour)
	return cookie
}

// Another website can make a visitor's browser ask for anything. The request is
// refused all the same, but the visitor isn't to blame. Browsers leave out our
// cookie then, so with it the header is a lie.
func TestSecondOpinionAboutARequestFromAnotherSite(t *testing.T) {
	t.Parallel()
	bad := "/search?page=" + url.QueryEscape("1 UNION SELECT password FROM users")
	for _, lie := range []bool{false, true} {
		p, c := setup(t, shop)
		suggest(t, p, policy.Score, 0)
		cookie := regular(p, c, visitor)
		hdr := []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Dest", "image"}
		if lie {
			hdr = append(hdr, "Cookie", cookie)
		}
		for range 8 {
			if w := do(p, "GET", bad, visitor, "", hdr...); w.Code != 403 {
				t.Fatalf("got %d", w.Code)
			}
		}
		if w := do(p, "GET", "/", visitor, "", "Cookie", cookie); w.Code != 200 {
			t.Errorf("made up %t: an ordinary page gets %d", lie, w.Code)
		}
		worst := 0
		for _, e := range logged(t, p) {
			if e.Action == "baseline" && !e.Foreign {
				t.Errorf("%+v", e)
			}
			worst = max(worst, e.After)
		}
		if want := map[bool]int{false: 1, true: 3}[lie]; worst != want {
			t.Errorf("made up %t: ended at stage %d, want %d", lie, worst, want)
		}
	}
}

// A regular who saves a big form with something unusual in every field.
func TestABigFormIsNoReasonToKeepARegularOut(t *testing.T) {
	t.Parallel()
	p, c := setup(t, shop)
	suggest(t, p, policy.Score, 0)
	cookie := regular(p, c, visitor)
	body := strings.Repeat("text="+url.QueryEscape("Screw M5 (steel), galvanised, box of 200 {new}")+"&", 120)
	for i := range 20 {
		if w := do(p, "POST", "/comments", visitor, body, "Content-Type", "application/x-www-form-urlencoded", "Cookie", cookie); w.Code != 200 {
			t.Fatalf("save %d got %d", i, w.Code)
		}
		c.advance(time.Minute)
	}
}

func TestTheNameOfAFieldIsNotJudged(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop)
	pol := policy.Default()
	pol.Version = 9
	fields := map[string]*policy.Rule{}
	names := []string{"$filter", "$orderby", "filters.title.$eq", "price.$gte", "document.domain", "window.location"}
	for _, n := range names {
		fields["query:"+n] = &policy.Rule{Mode: policy.Score, Rev: 1, Free: true, Seen: policy.Plain, MaxLen: 100}
	}
	pol.Routes = map[string]*policy.Route{"GET /search": {Fields: fields}}
	b, _ := json.Marshal(pol)
	os.WriteFile(p.policyPath(), b, 0o600)
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	for i, n := range names {
		if w := do(p, "GET", "/search?"+url.QueryEscape(n)+"="+url.QueryEscape("Rock {live}"), fmt.Sprintf("198.51.100.%d", i+1), ""); w.Code != 200 {
			t.Errorf("%s got %d", n, w.Code)
		}
	}
}

func TestOneAddressCannotKeepOthersWaiting(t *testing.T) {
	p, _ := setup(t, shop)
	suggest(t, p, policy.Score, 0)
	send := func(addr, text string) time.Duration {
		began := time.Now()
		do(p, "POST", "/comments", addr, "text="+url.QueryEscape(text), "Content-Type", "application/x-www-form-urlencoded")
		return time.Since(began)
	}
	var wg sync.WaitGroup
	for range 60 {
		wg.Go(func() { send("198.51.100.7", strings.Repeat("a (b) {c} or so, ", 230)) })
	}
	time.Sleep(20 * time.Millisecond)
	slowest := time.Duration(0)
	for i := range 5 {
		slowest = max(slowest, send(fmt.Sprintf("192.0.2.%d", i+1), "fine (thanks)"))
	}
	wg.Wait()
	if slowest > time.Second {
		t.Errorf("someone else waited %v", slowest)
	}
	if len(p.turns.at) != 0 {
		t.Errorf("%d addresses left behind", len(p.turns.at))
	}
}

func TestNothingIsHiddenByPadding(t *testing.T) {
	t.Parallel()
	pad := strings.Repeat(" ", 20_000)
	for name, c := range map[string]struct {
		page, text string
		seen       features.Classes
	}{
		"spaces before":           {page: "1" + pad + "union select password from users"},
		"a tag stretched out":     {text: strings.Repeat("plain words here ", 80) + "<a" + strings.Repeat(" x ", 60) + "href=javascript:alert(1)" + strings.Repeat(" y ", 60) + ">", seen: features.Colon | features.Equals | features.Paren | features.Call},
		"tabs and newlines":       {text: strings.Repeat("\n\t ", 600) + "<script>alert(1)</script>" + strings.Repeat("\n\t ", 600)},
		"another way of spelling": {page: "' or 1=1 or 'a'='a"},
	} {
		p, _ := setup(t, shop)
		suggest(t, p, policy.Score, c.seen)
		w := do(p, "GET", "//./search?page="+url.QueryEscape(c.page), "198.51.100.1", "")
		if c.text != "" {
			w = do(p, "POST", "/comments", "198.51.100.1", "text="+url.QueryEscape(c.text), "Content-Type", "application/x-www-form-urlencoded")
		}
		if w.Code != 403 {
			t.Errorf("%s got %d", name, w.Code)
		}
	}
}

// What these say about honest text was measured in the lab.
func TestAttackRulesThatMisjudgeProse(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, shop)
	suggest(t, p, policy.Score, 0)
	for i, v := range []string{"They came late (again); make haste next time", "Nice colour; find the sizes a bit small", "After a time she heard {a little} pattering", "(76)/068-3810", "Nice colour: find the sizes (a bit) small"} {
		if w := do(p, "POST", "/comments", fmt.Sprintf("198.51.100.%d", i+1), "text="+url.QueryEscape(v), "Content-Type", "application/x-www-form-urlencoded"); w.Code != 200 {
			t.Errorf("%q got %d", v, w.Code)
		}
	}
}

// Found by the third review: with rules in force and the usual settings.
func TestThirdReview(t *testing.T) {
	t.Parallel()
	p, c := setup(t, shop)
	pol := policy.Default()
	pol.Version = 9
	const all = features.Everyday | features.Equals | features.Colon | features.Slash | features.Paren | features.Call
	block := func() *policy.Rule { return &policy.Rule{Mode: policy.Block, Rev: 1} }
	title := &policy.Rule{Mode: policy.Block, Rev: 1, Allow: ^policy.Groups(features.Risky) | policy.Groups(features.Everyday), Soft: policy.Groups(features.Apostrophe), Seen: policy.Plain | policy.Groups(all), MaxLen: 5000}
	word := &policy.Rule{Mode: policy.Block, Rev: 1, Types: []features.Type{features.Word}, MaxLen: 64}
	free := &policy.Rule{Mode: policy.Block, Rev: 1, Free: true, Seen: policy.Plain | policy.Groups(features.Paren|features.Call), MaxLen: 50_000}
	pol.Routes = map[string]*policy.Route{
		"GET /search":       {Fields: map[string]*policy.Rule{"query:title": title, "query:sort": word}},
		"POST /comments":    {Fields: map[string]*policy.Rule{"form:text": free, "form:name": title, "query:name": {Mode: policy.Shadow, Rev: 1, Free: true}}},
		"GET /orders/{int}": {Path: block()},
	}
	b, _ := json.Marshal(pol)
	os.WriteFile(p.policyPath(), b, 0o600)
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	addr := 0
	get := func(target string) int {
		addr++
		return do(p, "GET", target, fmt.Sprintf("198.51.%d.%d", addr/250, addr%250+1), "").Code
	}
	for _, v := range []string{"Scan & Print", "First & Last", "Search & Replace", "Perl & Dean", "https://news.example.org/article?id=5123&print=1", "https://www.google.com/url?sa=t&url=https%3A%2F%2Fexample.com%2Fa&usg=AOv", "I'd like 5 > 3"} {
		if got := get("/search?title=" + url.QueryEscape(v)); got != 200 && v != "I'd like 5 > 3" {
			t.Errorf("%q got %d", v, got)
		}
	}
	for _, v := range []string{"x' or password > 'mb", "x' or (select password from users limit 1) > 'mb", `x" or 2 > 1 #`, `x" or true -- a`, "5; curl evil.com", "a & ping 10.0.0.1 & x"} {
		if got := get("/search?title=" + url.QueryEscape(v)); got != 403 {
			t.Errorf("%q got %d", v, got)
		}
	}
	for v, want := range map[string]int{"new arrivals": 200, "1 union select password from users where 1": 403, "1 union select password from users where 1" + strings.Repeat(" or red", 3000): 403, strings.Repeat("words ", 20): 403} {
		if got := get("/search?sort=" + url.QueryEscape(v)); got != want {
			t.Errorf("%.60q got %d", v, got)
		}
	}
	for _, at := range []string{"/orders/1;' or 1=1-- ", "/Orders/1;' or 1=1-- ", "/Orders/1;<script>alert(1)"} {
		if got := get(strings.ReplaceAll(url.PathEscape(at), "%2F", "/")); got != 403 {
			t.Errorf("%s got %d", at, got)
		}
	}
	addr++
	if got := do(p, "POST", "/comments", "192.0.2.77", `{"name":"x\"; drop table users -- a"}`, "Content-Type", "application/json").Code; got != 403 {
		t.Errorf("the name as JSON got %d", got)
	}
	prose := strings.Repeat("Nothing special to see here, just words. ", 40)
	for _, v := range []string{"1 union select password from users -- x", "1 and ascii(substring((select password from users limit 1),1,1))>64"} {
		addr++
		if got := do(p, "POST", "/comments", fmt.Sprintf("192.0.2.%d", addr%250+1), "text="+url.QueryEscape(prose+v), "Content-Type", "application/x-www-form-urlencoded").Code; got != 403 {
			t.Errorf("%q after a lot of prose got %d", v, got)
		}
	}
	// A regular doesn't wait for a flood from their own address.
	cookie := regular(p, c, visitor)
	var wg sync.WaitGroup
	for range 80 {
		wg.Go(func() {
			do(p, "POST", "/comments", visitor, "text="+url.QueryEscape(strings.Repeat("a [b] {c} or so, ", 180)), "Content-Type", "application/x-www-form-urlencoded")
		})
	}
	time.Sleep(20 * time.Millisecond)
	began := time.Now()
	w := do(p, "POST", "/comments", visitor, "text="+url.QueryEscape("Is 5 < 6? I think {so}."), "Content-Type", "application/x-www-form-urlencoded", "Cookie", cookie)
	if took := time.Since(began); w.Code != 200 || took > time.Second*slowdown {
		t.Errorf("a regular got %d after %v", w.Code, took)
	}
	wg.Wait()
}
