package policy

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"openwaf/internal/features"
)

var ex = features.New([]byte("k"))

func f(v string) features.Features { return ex.Extract("x", v) }

func TestRuleCheck(t *testing.T) {
	number := &Rule{Types: []features.Type{features.Int}, MaxLen: 4}
	id := &Rule{Types: []features.Type{features.UUID, features.Token}, MaxLen: 40}
	name := &Rule{Allow: Groups(features.Lower | features.Upper | features.Letter | features.Space | features.Dash), Soft: Groups(features.Apostrophe), MaxLen: 32}
	text := &Rule{Free: true, MaxLen: 200}
	const risky, soft = true, true
	for _, c := range []struct {
		rule  *Rule
		value string
		want  Verdict
	}{
		{number, "12", Verdict{}},
		{number, "", Verdict{}},
		{number, "1 OR 1=1", Verdict{"type", risky, false}},
		{number, "1 UNION SELECT a", Verdict{"type", risky, false}},
		{number, "sleep(5)", Verdict{"type", risky, false}},
		{number, "http://a.b/c", Verdict{"type", risky, false}},
		{number, "abc", Verdict{"type", false, false}},
		{number, "12,5", Verdict{"type", false, false}},
		{number, " 12 ", Verdict{}},
		{number, "5e-17", Verdict{"type", false, false}},
		{number, "3.5", Verdict{"type", false, false}},
		{number, "-1", Verdict{"negative", false, false}},
		{number, "123456", Verdict{"length", false, false}},
		{id, "9f86d081884c7d659a2feaa0c55ad015", Verdict{}},
		{id, "summer", Verdict{"type", false, false}},
		{id, "x' OR 1", Verdict{"type", risky, false}},
		{name, "Zoë Smith-Jones", Verdict{}},
		{name, "O'Brien", Verdict{"characters", risky, soft}},
		{name, "<b>", Verdict{"characters", risky, false}},
		{name, "O'Brien <b>", Verdict{"characters", risky, false}},
		{name, "J. Smith", Verdict{"characters", false, false}},
		{name, "a/*", Verdict{"characters", risky, false}},
		{name, strings.Repeat("a", 33), Verdict{"length", false, false}},
		{text, "It's <3 -- 100% & more; {ok}\nline two", Verdict{}},
		{text, "a\x00b", Verdict{"characters", risky, false}},
		{text, strings.Repeat("a ", 101), Verdict{"length", false, false}},
	} {
		if got := c.rule.Check(f(c.value)); got != c.want {
			t.Errorf("%q: %+v, want %+v", c.value, got, c.want)
		}
	}
	if got := name.Check(ex.Extract("password", "<b>")); got != (Verdict{}) {
		t.Errorf("a secret has no shape to check: %+v", got)
	}
}

func TestRulesAreReadableJSON(t *testing.T) {
	r := Rule{Mode: Block, Rev: 3, Allow: Groups(features.Lower | features.Dash), Soft: Groups(features.Apostrophe), MaxLen: 9}
	b, _ := json.Marshal(r)
	if s := string(b); !strings.Contains(s, `"allow":["lower","dash"]`) || !strings.Contains(s, `"soft":["apostrophe"]`) {
		t.Errorf("%s", s)
	}
	var back Rule
	if err := json.Unmarshal(b, &back); err != nil || !reflect.DeepEqual(r, back) {
		t.Errorf("%+v %v", back, err)
	}
	if json.Unmarshal([]byte(`{"mode":"block","allow":["lower","vowels"]}`), &back) == nil {
		t.Error("accepted a group that doesn't exist")
	}
}

// What is worth a second opinion: values that don't fit, also where a rule isn't
// strict yet, and signs that nobody uses in that field.
func TestDoubts(t *testing.T) {
	ex := features.New([]byte("k"))
	number := Rule{Types: []features.Type{features.Int}, MaxLen: 4}
	name := Rule{Allow: ^Groups(features.Risky), Seen: Plain, MaxLen: 80}
	free := Rule{Free: true, Seen: Plain | Groups(features.Paren|features.Slash), MaxLen: 1000}
	for _, c := range []struct {
		rule  Rule
		value string
		want  bool
	}{
		{number, "7", false}, {number, "12345", false}, {number, "1 or 1=1", true},
		{name, "Ann Lee", false}, {name, "O'Brien", true}, {name, "a (b)", true}, {name, "1 AND 1=1", true}, {name, "", false},
		{free, "well, (yes) and/or no. 10-12!", false}, {free, "a <b>", true}, {free, "x = y", true},
		{Rule{Free: true, MaxLen: 1000}, "a <b>", false}, // from before openwaf kept count
	} {
		for mode, asks := range map[Mode]bool{Shadow: false, Score: true, Block: true} {
			r := c.rule
			r.Mode = mode
			if _, got := r.Doubts(ex.Extract("x", c.value)); got != (c.want && asks) {
				t.Errorf("%s, %s: %q gives %t", mode, r, c.value, got)
			}
			r.Alone = true
			if _, got := r.Doubts(ex.Extract("x", c.value)); got {
				t.Errorf("%q: still asks", c.value)
			}
		}
	}
}

// Prices are 19.95 until someone enters 20.
func TestWholeNumbersAreDecimalNumbersToo(t *testing.T) {
	ex := features.New([]byte("k"))
	price := Rule{Mode: Block, Types: []features.Type{features.Decimal}, MaxLen: 8}
	if v := price.Check(ex.Extract("price", "20")); v.Kind != "" {
		t.Errorf("20: %+v", v)
	}
	code := Rule{Mode: Block, Types: []features.Type{features.Token}, MaxLen: 40}
	if v := code.Check(ex.Extract("code", "4929871236541287")); v.Kind != "" {
		t.Errorf("a code that happens to be all digits: %+v", v)
	}
	if v := code.Check(ex.Extract("code", "xKcdfGhtYwqPmnbVcxzLkj")); v.Kind != "" {
		t.Errorf("a code that happens to be all letters: %+v", v)
	}
	for _, short := range []string{"49298", "admin"} {
		if v := code.Check(ex.Extract("code", short)); v.Kind == "" {
			t.Errorf("%s is no code", short)
		}
	}
	amount := Rule{Mode: Block, Types: []features.Type{features.Int}, MaxLen: 8}
	if v := amount.Check(ex.Extract("n", "19.95")); v.Kind != "type" || v.Risky {
		t.Errorf("19.95 where only whole numbers go: %+v", v)
	}
}

// Where only single words were sent so far, a few plain words do no harm. They
// pass, and are worth a second opinion.
func TestAFewWordsWhereSingleOnesGo(t *testing.T) {
	ex := features.New([]byte("k"))
	words := Rule{Mode: Block, Types: []features.Type{features.Word, features.Token}, MaxLen: 64}
	for v, want := range map[string]Verdict{
		"women": {}, "women,AuthUsers": {Kind: "type", Soft: true}, "New Zealand": {Kind: "type", Soft: true}, "x UNION SELECT password FROM users": {Kind: "type", Soft: true},
		"https://evil.example/login": {Kind: "type"}, // an address isn't a word
		"women'; drop":               {Kind: "type", Risky: true}, "a=b": {Kind: "type", Risky: true},
	} {
		if got := words.Check(ex.Extract("filter", v)); got != want {
			t.Errorf("%q: %+v, want %+v", v, got, want)
		}
		if _, got := words.Doubts(ex.Extract("filter", v)); got != (want.Kind != "" && v != "https://evil.example/login") {
			t.Errorf("%q: asks for a second opinion: %t", v, got)
		}
	}
}

// Rules from before openwaf told these signs apart don't mention them.
func TestMarkupAndCallsAloneAreNoReason(t *testing.T) {
	ex := features.New([]byte("k"))
	old := Rule{Mode: Block, Allow: ^Groups(features.Risky | features.Markup | features.Call), MaxLen: 64}
	for _, v := range []string{"+31(0)612345678", "iPhone 15(128GB)", "Main St 5(rear)"} {
		if got := old.Check(ex.Extract("x", v)); got.Kind != "" {
			t.Errorf("%q: %+v", v, got)
		}
	}
	if got := old.Check(ex.Extract("x", "Smith & Sons")); !got.Soft {
		t.Errorf("everyday writing: %+v", got)
	}
}

func TestWhatIsUnusual(t *testing.T) {
	ex := features.New([]byte("k"))
	text := Rule{Mode: Block, Allow: ^Groups(features.Risky), Seen: Plain | Groups(features.Paren), MaxLen: 200}
	u, yes := text.Doubts(ex.Extract("x", "a (b) = <c>"))
	if want := Groups(features.Equals | features.Angle | features.Markup); !yes || !u.Hard || u.Signs != want {
		t.Errorf("%t %+v, want %b", yes, u, want)
	}
	if u, yes := text.Doubts(ex.Extract("x", "sleep(5)")); !yes || u.Hard || u.Signs != Groups(features.Call) {
		t.Errorf("%t %+v", yes, u)
	}
	// Where people paste code, a new sign is nothing special.
	forum := Rule{Mode: Block, Free: true, Seen: Plain | Groups(codeSigns&^features.Backslash)}
	if _, yes := forum.Doubts(ex.Extract("x", `a\\b <c> {d}`)); yes {
		t.Error("asks about code where everyone pastes it")
	}
}
