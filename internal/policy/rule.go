package policy

import (
	"encoding/json"
	"fmt"
	"math/bits"
	"slices"
	"strings"

	"openwaf/internal/features"
)

// Mode is how far a rule has come.
type Mode string

const (
	Learn  Mode = "learn"  // nothing is checked yet
	Shadow Mode = "shadow" // a mismatch is only recorded
	Score  Mode = "score"  // a mismatch raises suspicion
	Block  Mode = "block"  // a mismatch is refused
)

var modes = []Mode{Learn, Shadow, Score, Block}

// Stronger reports whether a does more than b.
func Stronger(a, b Mode) bool { return slices.Index(modes, a) > slices.Index(modes, b) }

// Groups is a set of character groups, written out by name in the policy file.
type Groups features.Classes

func (g Groups) MarshalJSON() ([]byte, error) {
	out := []string{}
	for i, n := range features.Names {
		if g&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return json.Marshal(out)
}

func (g *Groups) UnmarshalJSON(b []byte) error {
	var in []string
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	*g = 0
	for _, n := range in {
		i := slices.Index(features.Names, n)
		if i < 0 {
			return fmt.Errorf("unknown character group %q", n)
		}
		*g |= 1 << i
	}
	return nil
}

// Rule says what normal values of a field look like. It is written in terms of
// features only, so past traffic can be checked against a new rule.
type Rule struct {
	Mode   Mode            `json:"mode"`
	Rev    int             `json:"rev,omitempty"`   // goes up with every change, so a verdict can be traced to a version
	Types  []features.Type `json:"types,omitempty"` // for strict fields: the only kinds of value
	Allow  Groups          `json:"allow,omitempty"` // for others: the only character groups
	Soft   Groups          `json:"soft,omitempty"`  // groups a few real people use; these never block
	Free   bool            `json:"free,omitempty"`  // free text: anything but control characters
	MaxLen int             `json:"max_len,omitempty"`
	Neg    bool            `json:"neg,omitempty"` // negative numbers are normal

	// Seen holds the signs that people use here, also where any are allowed. The
	// others are worth a second opinion. Alone means that there is none, since the
	// attack rules misjudge what people send here.
	Seen  Groups `json:"seen,omitempty"`
	Alone bool   `json:"alone,omitempty"`

	// Lenient lets harmless mismatches pass, while the rule is in doubt. What
	// could be an attack is still refused.
	Lenient bool `json:"lenient,omitempty"`

	// Next is a stricter rule on trial. It only watches.
	Next *Rule `json:"next,omitempty"`
}

// Verdict is the result of a check. Kind is empty when the value fits.
type Verdict struct {
	Kind  string
	Risky bool // the mismatch could be an attack, not just something new
	Soft  bool // only tolerated characters are to blame
}

const (
	letters = features.Lower | features.Upper | features.Letter
	symbols = features.Equals | features.Paren | features.Plus | features.Hash | features.Colon | features.Newline
)

// suspicious reports whether a value, sent where only a number, date or ID
// belongs, could be code. Injection there needs no quotes: "1 OR 1=1" will do.
// A single word or a slip such as "12,5" can't do any harm.
func suspicious(f features.Features) bool {
	return f.Risky || f.Type == features.URL ||
		(f.Type == features.Text && (f.Classes&symbols != 0 || (f.Classes&letters != 0 && f.Classes&features.Space != 0)))
}

// Accepts reports whether a rule for certain kinds of value takes a kind. Where
// single words go, numbers, dates and codes will do as well, and a whole number
// is a decimal one too.
func (r *Rule) Accepts(t features.Type) bool {
	if t == features.Int && slices.Contains(r.Types, features.Decimal) {
		return true // prices are 19.95 until someone enters 20
	}
	switch t {
	case features.Bool, features.Int, features.Decimal, features.Date, features.UUID, features.Token:
		if slices.Contains(r.Types, features.Word) {
			return true
		}
	}
	return slices.Contains(r.Types, t)
}

// Code holds the signs that injected code needs and that plain words, names and
// numbers don't have.
const Code = features.Risky | features.Equals

func (r *Rule) Check(f features.Features) Verdict {
	if f.Type == features.Empty || f.Type == features.Secret {
		return Verdict{}
	}
	if len(r.Types) > 0 {
		switch {
		case !r.Accepts(f.Type) && !((f.Type == features.Int || f.Type == features.Word) && f.Len >= 16 && slices.Contains(r.Types, features.Token)): // a code can happen to have digits or letters only
			// Where only single words go, a few plain words are unusual, but no more.
			// Refusing them would protect nothing: attacks made of words alone get a
			// second opinion.
			wordy := slices.Contains(r.Types, features.Word) && !slices.ContainsFunc(r.Types, numeric)
			risky := f.Classes&Code != 0 || (!wordy && suspicious(f))
			plain := wordy && !risky && Groups(f.Classes)&^Plain == 0 && (r.MaxLen == 0 || f.Len <= r.MaxLen)
			return Verdict{Kind: "type", Risky: risky, Soft: plain}
		case f.Neg && !r.Neg:
			return Verdict{Kind: "negative"}
		case r.MaxLen > 0 && f.Len > r.MaxLen:
			return Verdict{Kind: "length"}
		}
		return Verdict{}
	}
	// Everyday writing may turn up in any text, such as the first customer called
	// Smith & Sons, so it never gets anyone refused.
	soft := features.Classes(r.Soft) | features.Everyday&^features.Classes(r.Allow)
	// Markup and calls only matter for a second opinion, see Doubts.
	extra := f.Classes &^ (features.Classes(r.Allow) | soft | features.Markup | features.Call)
	if r.Free {
		extra = f.Classes & features.Control
	}
	switch {
	case extra != 0:
		return Verdict{Kind: "characters", Risky: extra&Code != 0}
	case r.MaxLen > 0 && f.Len > r.MaxLen:
		return Verdict{Kind: "length"}
	case !r.Free && f.Classes&soft != 0:
		return Verdict{Kind: "characters", Risky: true, Soft: true}
	}
	return Verdict{}
}

// Plain holds what any text consists of. Nobody has to have used it before.
const Plain = Groups(features.Lower | features.Upper | features.Digit | features.Space | features.Newline | features.Letter |
	features.Dot | features.Dash | features.Underscore | features.Sentence)

// codeSigns are what code is full of. Where people use most of them, they paste
// code, and one more is nothing special.
const (
	codeSigns = features.Quote | features.Angle | features.Markup | features.Brace | features.Bracket | features.Backslash | features.Semicolon |
		features.Pipe | features.Dollar | features.Percent | features.Equals | features.Hash | features.Sequence | features.Call
	mostSigns = 8
)

// Unusual says what is unusual about a value.
type Unusual struct {
	Signs Groups // the signs nobody uses here; none if it is about the value as a whole
	Hard  bool   // the rule wouldn't accept the value, once it is in force

	// It has a comparison in it, next to a quote or another sign that lets code
	// in, as in x' or 1=1.
	Compares bool
}

// Doubts reports whether a value is unusual enough to ask the attack rules
// about it. That goes for rules that aren't in force yet too: unusual and like
// a known attack is enough together, where either alone isn't.
func (r *Rule) Doubts(f features.Features) (Unusual, bool) {
	var u Unusual
	if r.Alone || !Stronger(r.Mode, Shadow) || f.Type == features.Empty || f.Type == features.Secret {
		return u, false
	}
	v := r.Check(f)
	u.Hard = v.Risky && !v.Soft
	u.Compares = f.Classes&features.Equals != 0 && f.Classes&(features.Apostrophe|features.Everyday|features.Quote|features.Sequence|features.Hash) != 0
	if len(r.Types) > 0 {
		u.Compares = u.Compares || v.Kind == "type" // plain words where single ones go: that is nobody's phone number
		return u, v.Risky || (v.Kind == "type" && f.Type == features.Text)
	}
	if r.Seen != 0 {
		u.Signs = Groups(f.Classes) &^ (r.Seen | Plain)
	}
	if u.Hard {
		u.Signs |= Groups(f.Classes) &^ (r.Allow | r.Soft | Plain)
		return u, true
	}
	if !r.Free { // people write these everywhere, and attacks on short fields need little else
		u.Signs |= Groups(f.Classes) & Groups(features.Apostrophe|features.Everyday)
	}
	if bits.OnesCount64(uint64(features.Classes(r.Seen)&codeSigns)) >= mostSigns {
		return u, false
	}
	return u, u.Signs != 0
}

func numeric(t features.Type) bool {
	return t == features.Int || t == features.Decimal || t == features.Date || t == features.UUID || t == features.Bool
}

func (r *Rule) validate() error {
	if r.Next != nil {
		if r.Next.Next != nil || r.Next.Mode != Shadow {
			return fmt.Errorf("a rule on trial can only watch")
		}
		if err := r.Next.validate(); err != nil {
			return err
		}
	}
	if !slices.Contains(modes, r.Mode) {
		return fmt.Errorf("unknown mode %q", r.Mode)
	}
	for _, t := range r.Types {
		if !slices.Contains(features.Types, t) {
			return fmt.Errorf("unknown type %q", t)
		}
	}
	if r.MaxLen < 0 || r.Rev < 0 {
		return fmt.Errorf("negative limit")
	}
	return nil
}

var typeNames = map[features.Type]string{
	features.Bool: "yes/no", features.Int: "whole numbers", features.Decimal: "decimal numbers", features.Date: "dates",
	features.UUID: "IDs", features.Email: "email addresses", features.Token: "codes", features.Word: "single words",
}

// String describes what a rule accepts, for people.
func (r Rule) String() string {
	limit := ""
	if r.MaxLen > 0 {
		limit = fmt.Sprintf(", up to %d characters", r.MaxLen)
	}
	if r.Free {
		return "free text" + limit
	}
	if len(r.Types) > 0 {
		var names []string
		for _, t := range r.Types {
			if n := typeNames[t]; n != "" {
				names = append(names, n)
			} else {
				names = append(names, string(t))
			}
		}
		return strings.Join(names, ", ") + limit
	}
	named := func(g Groups) string {
		var out []string
		for i, n := range features.Names {
			if g&(1<<i)&Groups(features.Risky&^features.Everyday) != 0 { // that one goes without saying
				out = append(out, n)
			}
		}
		return strings.Join(out, ", ")
	}
	s := "text"
	if n := named(r.Allow); n != "" {
		s += " with " + n
	}
	if n := named(r.Soft); n != "" {
		s += ", tolerating " + n
	}
	return s + limit
}
