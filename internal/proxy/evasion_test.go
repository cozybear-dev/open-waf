package proxy

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"openwaf/internal/config"
	"openwaf/internal/control"
	"openwaf/internal/features"
	"openwaf/internal/policy"
)

// guarded is a policy as it looks after learning: a number, an ID in the path,
// a name and a JSON API.
func guarded(t *testing.T, tweak ...func(*config.Config)) (*Proxy, *clock) {
	t.Helper()
	p, c := setup(t, func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) }, append(tweak, quiet)...)
	text := policy.Groups(1<<uint(len(features.Names))-1) &^ policy.Groups(features.Risky)
	number := func() *policy.Rule {
		return &policy.Rule{Mode: policy.Block, Rev: 1, Types: []features.Type{features.Int}, MaxLen: 6}
	}
	name := &policy.Rule{Mode: policy.Block, Rev: 1, Allow: text, Soft: policy.Groups(features.Apostrophe), MaxLen: 80}
	pol := policy.Default()
	pol.Version = 1
	params := &policy.Rule{Mode: policy.Score, Rev: 1}
	pol.Routes = map[string]*policy.Route{
		"GET /search":       {Fields: map[string]*policy.Rule{"query:q": name, "query:page": number()}, Params: params},
		"GET /orders/{int}": {Path: &policy.Rule{Mode: policy.Block, Rev: 1}, Params: params},
		"POST /comments":    {Fields: map[string]*policy.Rule{"form:name": name, "form:first_name": name}, Params: params, Known: []string{"query:name"}},
		"POST /api/item":    {Fields: map[string]*policy.Rule{"json:id": number(), "json:title": name}, Params: params, Flags: []string{"dup_param"}},
		"GET /":             {Params: params},
	}
	b, _ := json.Marshal(pol)
	os.WriteFile(p.policyPath(), b, 0o600)
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	return p, c
}

const form = "application/x-www-form-urlencoded"

func TestWaysAroundARule(t *testing.T) {
	t.Parallel()
	p, _ := guarded(t)
	n := 0
	send := func(method, target, body string, hdr ...string) int {
		n++
		return do(p, method, target, fmt.Sprintf("198.51.%d.%d", n/250, n%250+1), body, hdr...).Code
	}
	const x = "name=%3Cscript%3E"
	for name, code := range map[string]int{
		"plain":                      send("POST", "/comments", x, "Content-Type", form),
		"odd content type":           send("POST", "/comments", x, "Content-Type", form+"; a"),
		"two charsets":               send("POST", "/comments", x, "Content-Type", form+"; charset=a; charset=b"),
		"comma":                      send("POST", "/comments", x, "Content-Type", form+", text/plain"),
		"upper case type":            send("POST", "/comments", x, "Content-Type", strings.ToUpper(form)),
		"no content type":            send("POST", "/comments", x),
		"two content types":          send("POST", "/comments", x, "Content-Type", "text/plain", "Content-Type", form),
		"odd multipart":              send("POST", "/comments", "--x\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\n<script>\r\n--x--\r\n", "Content-Type", "multipart/form-data; boundary=x; a"),
		"loose JSON as text":         send("POST", "/api/item", `{"x":NaN,"title":"<script>"}`, "Content-Type", "text/plain"),
		"unknown type":               send("POST", "/api/item", `title: <script>`, "Content-Type", "application/yaml"),
		"many parameters":            send("GET", "/search?"+strings.Repeat("a&", 600)+"q=%3Cscript%3E", ""),
		"upper case path":            send("GET", "/Search?q=%3Cscript%3E", ""),
		"trailing slash":             send("GET", "/search/?q=%3Cscript%3E", ""),
		"double slash":               send("GET", "//search?q=%3Cscript%3E", ""),
		"matrix parameter":           send("GET", "/search;a=b?q=%3Cscript%3E", ""),
		"dot segment":                send("GET", "/./search?q=%3Cscript%3E", ""),
		"parent segment":             send("GET", "/x/../search?q=%3Cscript%3E", ""),
		"extension":                  send("GET", "/search.json?q=%3Cscript%3E", ""),
		"ID and slash":               send("GET", "/orders/1'or/", ""),
		"list":                       send("GET", "/search?q[]=%3Cscript%3E", ""),
		"indexed":                    send("GET", "/search?page[0]=1%27", ""),
		"operator":                   send("GET", "/search?page[$gt]=", ""),
		"upper case name":            send("GET", "/search?Q=%3Cscript%3E", ""),
		"space in front":             send("GET", "/search?+q=%3Cscript%3E", ""),
		"NUL after the name":         send("GET", "/search?q%00=%3Cscript%3E", ""),
		"dot for underscore":         send("POST", "/comments", "first.name=%3Cscript%3E", "Content-Type", form),
		"JSON list":                  send("POST", "/api/item", `{"id":["1 or 1=1"]}`, "Content-Type", "application/json"),
		"JSON operator":              send("POST", "/api/item", `{"id":{"$gt":""}}`, "Content-Type", "application/json"),
		"JSON upper case":            send("POST", "/api/item", `{"ID":"1 or 1=1"}`, "Content-Type", "application/json"),
		"known elsewhere":            send("POST", "/comments?name=%3Cscript%3E", "", "Content-Type", form),
		"tolerated value in front":   send("POST", "/comments", "name=O%27Brien&"+x, "Content-Type", form),
		"tolerated value in the URL": send("POST", "/comments?name=O%27Brien", x, "Content-Type", form),
		"path as a code":             send("GET", "/search?page=../../../../etc/X11/../passwd", ""),
	} {
		if code != 403 {
			t.Errorf("%s: %d", name, code)
		}
	}
	for name, code := range map[string]int{
		"plain":          send("POST", "/comments", "name=Ann+Smith", "Content-Type", form),
		"odd type":       send("POST", "/comments", "name=Ann+Smith", "Content-Type", form+"; a"),
		"slash":          send("GET", "/search/?q=shoes&page=2", ""),
		"list":           send("GET", "/search?q[]=shoes", ""),
		"spaces around":  send("GET", "/search?page=+2+", ""),
		"new page":       send("GET", "/orders/export", ""),
		"a file":         send("GET", "/orders/Annual%20report.pdf", ""),
		"copied comma":   send("GET", "/orders/1841,", ""),
		"empty body":     send("POST", "/comments", ""),
		"JSON, all fine": send("POST", "/api/item", `{"id":4,"title":"Lamp"}`, "Content-Type", "application/json"),
	} {
		if code != 200 {
			t.Errorf("ordinary, %s: %d", name, code)
		}
	}
}

// Whatever a link adds to an address, it must never cost anyone access.
func TestAdvertsCostNothing(t *testing.T) {
	t.Parallel()
	p, _ := guarded(t)
	for i := range 60 {
		if w := do(p, "GET", "/?utm_campaign=Summer%7CSale&gclid=x%27%3B"+fmt.Sprint(i), visitor, ""); w.Code != 200 {
			t.Fatalf("visitor %d got %d", i, w.Code)
		}
	}
	if s := stageOf(p, visitor); s > 1 {
		t.Errorf("the shared address is at stage %d", s)
	}
	// Not even for someone already under suspicion.
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = attacker + ":1"
	for range 4 {
		do(p, "GET", "/search?page=1%27", attacker, "")
	}
	if s := stageOf(p, attacker); s != 3 {
		t.Fatalf("setup: stage %d", s)
	}
	if w := do(p, "GET", "/?fbclid=abc", attacker, ""); w.Code != 200 {
		t.Errorf("at stage 3: %d", w.Code)
	}
}

func TestSlipsAreNotAttacks(t *testing.T) {
	t.Parallel()
	p, _ := guarded(t)
	for range 30 {
		for _, v := range []string{"shoes", "undefined", "3.5", "5.55e-17", "1,5"} {
			do(p, "GET", "/search?page="+v, visitor, "")
		}
	}
	if s := stageOf(p, visitor); s > 2 {
		t.Errorf("typing mistakes led to stage %d", s)
	}
}

func TestFullMemoryBlamesNobody(t *testing.T) {
	t.Parallel()
	p, _ := guarded(t)
	p.inspecting.Store(maxInspecting)
	for range 20 {
		if w := do(p, "POST", "/comments", visitor, "name=Ann", "Content-Type", form); w.Code != 503 {
			t.Fatalf("a checked form while there is no room to check: %d, want 503", w.Code)
		}
	}
	if s := stageOf(p, visitor); s != 0 {
		t.Errorf("visitor at stage %d", s)
	}
	if w := do(p, "POST", "/elsewhere", visitor, "name=Ann", "Content-Type", form); w.Code != 200 {
		t.Errorf("a page without rules: %d", w.Code)
	}
}

func TestOneAddressCannotHoldAllTheMemory(t *testing.T) {
	t.Parallel()
	p, _ := guarded(t)
	front := httptest.NewServer(p)
	defer front.Close()
	for range 40 {
		conn, err := net.Dial("tcp", front.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprintf(conn, "POST /comments HTTP/1.1\r\nHost: x\r\nContent-Type: %s\r\nContent-Length: 1048576\r\n\r\nname=", form)
	}
	time.Sleep(300 * time.Millisecond)
	if held := p.inspecting.Load(); held > 16<<20 || held == 0 {
		t.Errorf("one address holds %d MB", held>>20)
	}
	if w := do(p, "POST", "/comments", visitor, "name=Ann", "Content-Type", form); w.Code != 200 {
		t.Errorf("someone else got %d", w.Code)
	}
}

func TestPausedRulesStillStopAttacks(t *testing.T) {
	t.Parallel()
	p, c := guarded(t)
	jars, addrs := regulars(t, p, c, 5)
	get := func(i int, target string) int { return do(p, "GET", target, addrs[i], "", "Cookie", jars[i]).Code }
	for i := range 3 {
		get(i, "/search?page=12345678")
	}
	if got := get(4, "/search?page=12345678"); got != 200 {
		t.Fatalf("setup: the rule isn't paused: %d", got)
	}
	if got := do(p, "GET", "/search?page=1%27+or+1", attacker, "").Code; got != 403 {
		t.Errorf("an attack on a paused rule got %d", got)
	}
}

// Requests by another method don't show that the rule is wrong for its page.
func TestBreakerNeedsTheRulesOwnPage(t *testing.T) {
	t.Parallel()
	p, c := guarded(t)
	jars, addrs := regulars(t, p, c, 3)
	long := strings.Repeat("a", 100)
	for i := range 3 {
		if got := do(p, "GET", "/comments?name="+long, addrs[i], "", "Cookie", jars[i]).Code; got != 403 {
			t.Fatalf("setup: %d", got)
		}
	}
	if w := do(p, "POST", "/comments", visitor, "name="+long, "Content-Type", form); w.Code != 403 {
		t.Errorf("three visitors using the wrong method paused the rule: %d", w.Code)
	}
}

func TestStrictStageAllowsWhatIsNormalForAPage(t *testing.T) {
	t.Parallel()
	p, _ := guarded(t)
	for range 4 {
		do(p, "GET", "/search?page=1%27", attacker, "")
	}
	if s := stageOf(p, attacker); s != 3 {
		t.Fatalf("setup: stage %d", s)
	}
	if w := do(p, "POST", "/api/item?a=1&a=2", attacker, `{"id":4}`, "Content-Type", "application/json"); w.Code != 200 {
		t.Errorf("a repeated parameter, normal on this page: %d", w.Code)
	}
	if w := do(p, "GET", "/orders/4?a=1&a=2", attacker, ""); w.Code != 403 {
		t.Errorf("the same where it isn't normal: %d", w.Code)
	}
}

func TestReleaseCommand(t *testing.T) {
	t.Parallel()
	p, c := guarded(t)
	if res := p.command(control.Request{Op: "release"}); !res.OK || !p.breaker.Releasing(c.now().Add(47*time.Hour)) || p.breaker.Releasing(c.now().Add(49*time.Hour)) {
		t.Errorf("%+v", res)
	}
}
