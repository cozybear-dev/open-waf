package policy

import (
	"testing"
	"time"

	"openwaf/internal/features"
)

func TestTemporaryPatterns(t *testing.T) {
	now := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	p := &Policy{Version: 1, Temporary: []Pattern{
		{ID: "a", Page: "POST /comments", Field: "form:text", Signs: Groups(features.Angle | features.Paren), Mode: Score, Expires: now.Add(time.Hour)},
		{ID: "b", Signs: Groups(features.Dollar | features.Brace), MinLen: 10, Mode: Block, Expires: now.Add(time.Hour)},
		{ID: "c", Signs: Groups(features.Percent), Mode: Block, Expires: now.Add(-time.Hour)},
	}}
	if err := p.prepare(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ page, loc, name, v, want string }{
		{"POST /comments", "form", "text", "<b>(x)", "pattern|a pattern score risky"},
		{"POST /comments", "form", "text", "<b>", ""},
		{"POST /comments", "form", "other", "<b>(x)", ""},
		{"GET /x", "form", "text", "<b>(x)", ""},
		{"", "query", "q", "${something}", "pattern|b pattern block risky"},
		{"", "query", "q", "${a}", ""},
		{"", "query", "q", "100%", ""},
	} {
		if got := show(p.Matches(now, c.page, []Value{val(c.loc, c.name, c.v)})); got != c.want {
			t.Errorf("%s %s: %q, want %q", c.page, c.v, got, c.want)
		}
	}
	for name, bad := range map[string]Pattern{
		"no signs": {ID: "x", Mode: Score, Expires: now}, "harmless": {ID: "x", Mode: Score, Signs: Groups(features.Lower), Expires: now},
		"no end": {ID: "x", Mode: Score, Signs: Groups(features.Angle)}, "no name": {Mode: Score, Signs: Groups(features.Angle), Expires: now},
	} {
		if (&Policy{Version: 1, Temporary: []Pattern{bad}}).Valid() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestARuleOnTrialOnlyWatches(t *testing.T) {
	r := &Rule{Mode: Block, Rev: 2, Allow: Groups(features.Lower | features.Space | features.Dash), MaxLen: 50,
		Next: &Rule{Mode: Shadow, Rev: 1_000_001, Types: []features.Type{features.Word}, MaxLen: 20}}
	p := &Policy{Version: 1, Routes: map[string]*Route{"GET /a": {Fields: map[string]*Rule{"query:sort": r}}}}
	if err := p.prepare(); err != nil {
		t.Fatal(err)
	}
	_, ms := p.Check("GET", "/a", []Value{val("query", "sort", "two words")}, nil)
	if show(ms) != "GET /a|query:sort type shadow" || ms[0].Rev != 1_000_001 {
		t.Errorf("%+v", ms)
	}
	_, ms = p.Check("GET", "/a", []Value{val("query", "sort", "a;b")}, nil)
	if len(ms) != 2 || show(ms[:1]) != "GET /a|query:sort characters block risky" {
		t.Errorf("%+v", ms)
	}
}

// A field that only takes single words puts up with a few, and refuses signs
// without calling all of them attacks.
func TestWordsRule(t *testing.T) {
	r := &Rule{Types: []features.Type{features.Word}, MaxLen: 20}
	for v, want := range map[string]Verdict{"price": {}, "new arrivals": {Kind: "type", Soft: true}, "new/arrivals": {Kind: "type"}, "a;b": {Kind: "type", Risky: true}} {
		if got := r.Check(f(v)); got != want {
			t.Errorf("%s: %+v", v, got)
		}
	}
}

func TestExclusionsFollowMergedPages(t *testing.T) {
	p := &Policy{Version: 1, Collapse: []string{"/products/*"}, Exclusions: []Exclusion{{942100, "/products/{any}"}}}
	if err := p.prepare(); err != nil {
		t.Fatal(err)
	}
	if !p.Excluded(942100, "/products/red-shoes") || p.Excluded(942100, "/about/us") {
		t.Error("the exclusion should cover every product page and nothing else")
	}
	// Made before the pages were merged, by the operator for one of them.
	p = &Policy{Version: 1, Collapse: []string{"/products/*"}, Exclusions: []Exclusion{{942100, "/products/lamp"}}}
	if err := p.prepare(); err != nil {
		t.Fatal(err)
	}
	if !p.Excluded(942100, "/products/lamp") {
		t.Error("merging the pages brought the false alarms back")
	}
}
