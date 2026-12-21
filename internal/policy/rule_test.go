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
		{name, "a--b", Verdict{"characters", risky, false}},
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
