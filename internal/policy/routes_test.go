package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwaf/internal/features"
)

func number(m Mode) *Rule {
	return &Rule{Mode: m, Rev: 1, Types: []features.Type{features.Int}, MaxLen: 6}
}

func shopPolicy(t testing.TB) *Policy {
	t.Helper()
	p := &Policy{Version: 1, Collapse: []string{"/users/*"}, Routes: map[string]*Route{
		"GET /search": {Fields: map[string]*Rule{"query:page": number(Block)}, Known: []string{"query:q"}, Params: &Rule{Mode: Score, Rev: 1}},
		"POST /login": {Fields: map[string]*Rule{"form:email": {Mode: Block, Rev: 2, Types: []features.Type{features.Email}, MaxLen: 60}, "form:code": number(Shadow)},
			Known: []string{"form:password"}, Params: &Rule{Mode: Shadow, Rev: 1}, Flags: []string{"oversize"}},
		"GET /orders/{int}":  {Path: &Rule{Mode: Block, Rev: 1}},
		"GET /users/{any}":   {Path: &Rule{Mode: Block, Rev: 1}},
		"GET /tags/{text}":   {Fields: map[string]*Rule{"path:1": {Mode: Block, Rev: 1, Allow: Groups(features.Lower | features.Space), MaxLen: 30}}},
		"POST /cart/{int}/x": {Fields: map[string]*Rule{"json:items[].qty": number(Score)}, Path: &Rule{Mode: Score, Rev: 1}},
	}}
	if err := p.prepare(); err != nil {
		t.Fatal(err)
	}
	return p
}

func val(loc, name, v string) Value { return Value{Loc: loc, Name: name, F: ex.Extract(name, v)} }

func show(ms []Mismatch) string {
	var out []string
	for _, m := range ms {
		s := fmt.Sprintf("%s %s %s", m.Rule, m.Kind, m.Mode)
		if m.Risky {
			s += " risky"
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

func TestCheckRequests(t *testing.T) {
	p := shopPolicy(t)
	for _, c := range []struct {
		name, method, shape string
		fields              []Value
		flags               []string
		route, want         string
	}{
		{"normal", "GET", "/search", []Value{val("query", "q", "red <b>"), val("query", "page", "2")}, nil, "GET /search", ""},
		{"attack", "GET", "/search", []Value{val("query", "page", "2'")}, nil, "GET /search", "GET /search|query:page type block risky"},
		{"HEAD is GET", "HEAD", "/search", []Value{val("query", "page", "2'")}, nil, "GET /search", "GET /search|query:page type block risky"},
		{"new parameter", "GET", "/search", []Value{val("query", "utm_source", "mail")}, nil, "GET /search", "GET /search|params unknown score"},
		{"moved to the query", "POST", "/login", []Value{val("query", "email", "' or 1=1--")}, nil, "POST /login", "POST /login|form:email type block risky"},
		{"other method", "GET", "/login", []Value{val("query", "email", "' or 1=1--")}, nil, "", "POST /login|form:email type block risky"},
		{"other method, fine", "GET", "/login", []Value{val("query", "email", "a@b.co")}, nil, "", ""},
		{"unreadable body", "POST", "/login", nil, []string{"bad_json"}, "POST /login", "POST /login|body bad_json block risky"},
		{"usual oddity", "POST", "/login", nil, []string{"oversize", "dup_param"}, "POST /login", ""},
		{"no body rules here", "GET", "/search", nil, []string{"bad_json"}, "GET /search", ""},
		{"attack in the path", "GET", "/orders/{text}", []Value{val("path", "1", "1' or 1=1")}, nil, "GET /orders/{int}", "GET /orders/{int}|path type block risky"},
		{"attack mid-path", "POST", "/cart/{text}/x", []Value{val("path", "1", "1;x"), val("json", "items[].qty", "2")}, nil, "POST /cart/{int}/x", "POST /cart/{int}/x|path type score risky"},
		{"new page", "GET", "/orders/export", nil, nil, "", ""},
		{"unknown is never risky", "GET", "/search", []Value{val("query", "utm", "a|b")}, nil, "GET /search", "GET /search|params unknown score"},
		{"new page, not in English", "GET", "/orders/{text}", []Value{val("path", "1", "überblick")}, nil, "", ""},
		{"words where a number goes", "GET", "/orders/{text}", []Value{val("path", "1", "1 or 1=1")}, nil, "GET /orders/{int}", "GET /orders/{int}|path type block risky"},
		{"collapsed", "GET", "/users/jane", nil, nil, "GET /users/{any}", ""},
		{"collapsed code", "GET", "/users/{token}", nil, nil, "GET /users/{any}", ""},
		{"collapsed, spaces", "GET", "/users/{text}", []Value{val("path", "1", "jane doe")}, nil, "GET /users/{any}", ""},
		{"collapsed, attack", "GET", "/users/{text}", []Value{val("path", "1", "<script>")}, nil, "GET /users/{any}", "GET /users/{any}|path type block risky"},
		{"collapsed, an ordinary name", "GET", "/users/{text}", []Value{val("path", "1", "O'Brien & Sons")}, nil, "GET /users/{any}", ""},
		{"text in the path", "GET", "/tags/{text}", []Value{val("path", "1", "red wine")}, nil, "GET /tags/{text}", ""},
		{"attack in text path", "GET", "/tags/{text}", []Value{val("path", "1", "a<b")}, nil, "GET /tags/{text}", "GET /tags/{text}|path:1 characters block risky"},
		{"unknown route", "GET", "/nothing", []Value{val("query", "x", "<b>")}, nil, "", ""},
		{"repeated", "GET", "/search", []Value{val("query", "page", "a"), val("query", "page", "b'")}, nil, "GET /search", "GET /search|query:page type block risky"},
	} {
		route, ms := p.Check(c.method, c.shape, c.fields, c.flags)
		if route != c.route || show(ms) != c.want {
			t.Errorf("%s: %q %q, want %q %q", c.name, route, show(ms), c.route, c.want)
		}
	}
}

func TestSoftCharactersOnlyScore(t *testing.T) {
	p := &Policy{Version: 1, Routes: map[string]*Route{"POST /a": {Fields: map[string]*Rule{
		"form:name": {Mode: Block, Rev: 1, Allow: Groups(features.Lower | features.Upper), Soft: Groups(features.Apostrophe), MaxLen: 32}}}}}
	if err := p.prepare(); err != nil {
		t.Fatal(err)
	}
	_, ms := p.Check("POST", "/a", []Value{val("form", "name", "O'Brien")}, nil)
	if len(ms) != 1 || !ms[0].Soft || ms[0].Mode != Score {
		t.Errorf("%+v", ms)
	}
}

func TestALenientRuleStillStopsAttacks(t *testing.T) {
	r := number(Block)
	r.Lenient = true
	p := &Policy{Version: 1, Routes: map[string]*Route{"GET /a": {Fields: map[string]*Rule{"query:n": r}}}}
	if err := p.prepare(); err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]string{"12345678": "GET /a|query:n length shadow", "1'": "GET /a|query:n type block risky", "3": ""} {
		if _, ms := p.Check("GET", "/a", []Value{val("query", "n", v)}, nil); show(ms) != want {
			t.Errorf("%s: %s, want %s", v, show(ms), want)
		}
	}
}

func TestBlockingMismatchesAreNeverDropped(t *testing.T) {
	r := &Route{Fields: map[string]*Rule{}}
	var in []Value
	for i := range 30 {
		name := fmt.Sprintf("a%02d", i)
		r.Fields["query:"+name] = number(Score)
		in = append(in, val("query", name, "x'"))
	}
	r.Fields["query:z"] = number(Block)
	p := &Policy{Version: 1, Routes: map[string]*Route{"GET /a": r}}
	if err := p.prepare(); err != nil {
		t.Fatal(err)
	}
	_, ms := p.Check("GET", "/a", append(in, val("query", "z", "1'")), nil)
	if !strings.Contains(show(ms), "query:z type block") {
		t.Error(show(ms))
	}
}

func TestEmptyPolicyChecksNothing(t *testing.T) {
	if route, ms := Default().Check("GET", "/x", []Value{val("query", "a", "'")}, nil); route != "" || ms != nil {
		t.Errorf("%q %v", route, ms)
	}
}

func TestBadRoutesAreRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.json")
	s := NewStore(path)
	many := `{"version":2,"routes":{"GET /":{"fields":{"query:a0":{"mode":"score"}`
	for i := range 20_001 {
		many += fmt.Sprintf(`,"query:b%d":{"mode":"score"}`, i)
	}
	for name, body := range map[string]string{
		"mode":     `{"version":2,"routes":{"GET /":{"fields":{"query:a":{"mode":"destroy"}}}}}`,
		"no mode":  `{"version":2,"routes":{"GET /":{"fields":{"query:a":{}}}}}`,
		"type":     `{"version":2,"routes":{"GET /":{"fields":{"query:a":{"mode":"score","types":["poem"]}}}}}`,
		"route":    `{"version":2,"routes":{"/x":{}}}`,
		"field":    `{"version":2,"routes":{"GET /":{"fields":{"a":{"mode":"score"}}}}}`,
		"collapse": `{"version":2,"collapse":["/users"]}`,
		"params":   `{"version":2,"routes":{"GET /":{"params":{"mode":"block"}}}}`,
		"too many": many + `}}}}`,
	} {
		os.WriteFile(path, []byte(body), 0o600)
		if err := s.Reload(); err == nil || s.Current().Version != 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}

func BenchmarkCheck(b *testing.B) {
	p := &Policy{Version: 1, Routes: map[string]*Route{}}
	for i := range 50 {
		r := &Route{Fields: map[string]*Rule{}}
		for j := range 10 {
			r.Fields[fmt.Sprintf("form:f%d", j)] = &Rule{Mode: Block, Rev: 1, Allow: Groups(features.Lower), MaxLen: 50}
		}
		p.Routes[fmt.Sprintf("POST /api/r%c%c/{int}", 'a'+i%26, 'a'+i/26)] = r
	}
	if err := p.prepare(); err != nil {
		b.Fatal(err)
	}
	var in []Value
	for j := range 10 {
		in = append(in, val("form", fmt.Sprintf("f%d", j), "hello"))
	}
	b.ReportAllocs()
	for b.Loop() {
		if route, ms := p.Check("POST", "/api/rca/{int}", in, nil); route == "" || ms != nil {
			b.Fatal(route, ms)
		}
	}
}

func TestDoubtsFindTheRuleWhereverTheFieldIsSent(t *testing.T) {
	text := &Rule{Mode: Score, Rev: 3, Allow: ^Groups(features.Risky), Seen: Plain, MaxLen: 80}
	p := &Policy{Version: 1, Routes: map[string]*Route{"GET /search": {Fields: map[string]*Rule{"query:q": text}}, "GET /tags/{text}": {Fields: map[string]*Rule{"path:1": text}}}}
	if err := p.prepare(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		method, shape string
		v             Value
		want          string
	}{
		{"GET", "/search", val("query", "q", "1=1"), "GET /search|query:q"},
		{"POST", "/search", val("form", "q", "1=1"), "GET /search|query:q"},
		{"GET", "/search", val("query", "q", "shoes"), ""},
		{"GET", "/search", val("query", "new", "1=1"), ""}, // adverts add anything
		{"GET", "/tags/{text}", val("path", "1", "a=(b)"), "GET /tags/{text}|path:1"},
		{"GET", "/other", val("query", "q", "1=1"), ""},
	} {
		got := ""
		for _, d := range p.Doubts(c.method, c.shape, []Value{val("query", "z", "1"), c.v}) {
			if got += d.Rule; d.At != 1 || d.Rev != 3 {
				t.Errorf("%+v", d)
			}
		}
		if got != c.want {
			t.Errorf("%s %s %s: %q, want %q", c.method, c.shape, c.v.Name, got, c.want)
		}
	}
}

// A new combination of steps in an address, with text where text is normal, is
// a new page. It must not be held against the page that looks most like it.
func TestTextInANewAddressIsNoMisfit(t *testing.T) {
	block := func() *Rule { return &Rule{Mode: Block, Rev: 1} }
	p := &Policy{Version: 1, Routes: map[string]*Route{
		"GET /thumb/{token}/{text}/{int}": {Path: block()}, "GET /thumb/{token}/{int}/{token}": {Path: block()}, "GET /n/{int}/x": {Path: block()}}}
	if err := p.prepare(); err != nil {
		t.Fatal(err)
	}
	thumb := []Value{val("path", "1", "aGVsbG8gd29ybGQgdGhpcyBpcw=="), val("path", "2", "filters:max_bytes(150000):format(webp)"), val("path", "3", "20190614aGVsbG8gd29ybGQ")}
	if route, ms := p.Check("GET", "/thumb/{token}/{text}/{token}", thumb, nil); len(ms) != 0 {
		t.Errorf("%q %s", route, show(ms))
	}
	if d := p.Doubts("GET", "/thumb/{token}/{text}/{token}", thumb); len(d) != 1 || d[0].At != 1 || d[0].Rule != "GET /thumb/{token}/{int}/{token}|path" {
		t.Errorf("a second opinion about %+v", d)
	}
	if _, ms := p.Check("GET", "/n/{text}/x", []Value{val("path", "1", "1 or (1=1)")}, nil); len(ms) != 1 {
		t.Errorf("an attack where only numbers go: %s", show(ms))
	}
}

// An attack in an address isn't refused for looking like O'Brien, but it does get
// a second opinion, in whatever way the address is written.
func TestDoubtsAboutAddresses(t *testing.T) {
	block := func() *Rule { return &Rule{Mode: Block, Rev: 2} }
	p := &Policy{Version: 1, Collapse: []string{"/brand/*"}, Routes: map[string]*Route{
		"GET /brand/{any}": {Path: block()}, "GET /items/{int}/edit": {Path: block(), Fields: map[string]*Rule{"query:page": number(Block)}}, "GET /items/{text}": {Path: block()},
		"GET /tags/{text}": {Path: block(), Fields: map[string]*Rule{"path:1": {Mode: Block, Rev: 2, Allow: ^Groups(features.Risky), Seen: Plain, MaxLen: 90}}}}}
	if err := p.prepare(); err != nil {
		t.Fatal(err)
	}
	const sql = "x' or 1=1 or 'a'='a"
	for _, c := range []struct {
		shape, name, value string
		others             []Place
		want               string
	}{
		{"/brand/{text}", "1", sql, nil, "GET /brand/{any}|path 0"},
		{"/brand/{text}", "1", "L'Oreal", nil, "GET /brand/{any}|path 0"},
		{"/brand/acme", "", "", nil, ""},
		{"/items/{text}/edit", "1", "1 or 1=1", nil, "GET /items/{int}/edit|path 0"},
		{"/tags/{text}", "1", sql, nil, "GET /tags/{text}|path:1 0"},
		{"//tags/{text}", "2", sql, []Place{{"/x", nil}, {"/tags/{text}", []Value{val("path", "1", sql)}}}, "GET /tags/{text}|path:1 2GET /tags/{text}|path 0"},
	} {
		_, ms := p.Check("GET", c.shape, []Value{val("path", c.name, c.value), val("query", "page", "1 union")}, nil, c.others...)
		if blocks := strings.Contains(show(ms), "query:page type block"); blocks != strings.Contains(c.shape, "/edit") {
			t.Errorf("%s: %s", c.shape, show(ms))
		}
		got := ""
		for _, d := range p.Doubts("GET", c.shape, []Value{val("path", c.name, c.value)}, c.others...) {
			got += fmt.Sprintf("%s %d", d.Rule, d.Place)
		}
		if got != c.want {
			t.Errorf("%s %s: %q, want %q", c.shape, c.value, got, c.want)
		}
	}
}

// A field without a rule: only what people don't use there is asked about.
func TestDoubtsAboutFieldsWithoutARule(t *testing.T) {
	routes := func(mode Mode) *Policy {
		p := &Policy{Version: 1, Routes: map[string]*Route{"GET /search": {Params: &Rule{Mode: mode, Rev: 1}, Known: []string{"query:q", "query:f"},
			Open: map[string]Groups{"query:q": Plain, "query:f": Plain | Groups(features.Quote|features.Brace|features.Colon)}}}}
		if err := p.prepare(); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, c := range []struct {
		field, value string
		mode         Mode
		want         bool
	}{
		{"q", "", Score, false}, {"q", "red shoes", Score, false}, {"q", "apple')) UNION", Score, true}, {"q", "apple')) UNION", Shadow, false},
		{"f", `{"a":"b"}`, Score, false}, {"f", `{"a":"<b>"}`, Score, true}, {"new", "<b>", Score, false},
	} {
		p := routes(c.mode)
		got := p.Doubts("GET", "/search", []Value{val("query", c.field, c.value)})
		if (len(got) == 1) != c.want || (c.want && (got[0].Rule != "GET /search|query:"+c.field || got[0].Rev != 0 || got[0].Hard)) {
			t.Errorf("%s=%s: %+v", c.field, c.value, got)
		}
		if _, ms := p.Check("GET", "/search", []Value{val("query", c.field, c.value)}, nil); len(ms) > 0 && c.field != "new" {
			t.Errorf("%s=%s is held against someone: %s", c.field, c.value, show(ms))
		}
	}
}
