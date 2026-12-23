// Package tuner moves learned rules from watching to blocking, checks every
// step against real traffic, and repairs the ones that turn out wrong.
package tuner

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"time"

	"openwaf/internal/features"
	"openwaf/internal/learn"
	"openwaf/internal/policy"
)

// Life is a rule and its history.
type Life struct {
	Rule    policy.Rule `json:"rule"`
	Since   time.Time   `json:"since"`          // in this mode since
	Born    int         `json:"born"`           // policy version this revision appeared in; 0 until published
	Thin    bool        `json:"thin,omitempty"` // too little traffic to go further
	Support int         `json:"support,omitempty"`
	BlockAt time.Time   `json:"block_at,omitzero"`
	Trial   time.Time   `json:"trial,omitzero"`    // lenient until then, to see whether the app agrees with the rule
	NoTrial time.Time   `json:"no_trial,omitzero"` // don't do that again before
	Tripped time.Time   `json:"tripped,omitzero"`  // paused by the proxy while we had to keep our hands off
	Checked time.Time   `json:"checked,omitzero"`  // last week's traffic objected then
	Quiet   time.Time   `json:"quiet,omitzero"`    // the operator has seen what happened before
	Hold    time.Time   `json:"hold,omitzero"`     // the operator decided; hands off until then
	Pinned  bool        `json:"pinned,omitempty"`
	Alone   time.Time   `json:"alone,omitzero"`  // no second opinion until then
	Tight   bool        `json:"tight,omitempty"` // made stricter on purpose; learning leaves it so
	Next    *Candidate  `json:"next,omitempty"`
	Was     *Undoable   `json:"was,omitempty"`
	Tries   int         `json:"tries,omitempty"`
	Note    string      `json:"note,omitempty"` // what keeps it from the next step
}

// Candidate is a stricter rule on trial next to the one in force.
type Candidate struct {
	Rule     policy.Rule `json:"rule"`
	Since    time.Time   `json:"since"`
	Born     int         `json:"born"`
	Checked  time.Time   `json:"checked,omitzero"`
	Proposal string      `json:"proposal"`
}

// Undoable is the rule before the analyst had it made stricter.
type Undoable struct {
	Rule     policy.Rule `json:"rule"`
	Proposal string      `json:"proposal"`
	Accepted bool        `json:"accepted,omitempty"` // by the operator, so only they take it back
}

// Held is a change that needs a person's judgement.
type Held struct {
	ID      string              `json:"id"`
	Rule    string              `json:"rule"`
	Why     string              `json:"why"`
	Clients int                 `json:"clients"`
	Nets    int                 `json:"networks"`
	Values  []features.Features `json:"values,omitempty"`
	Since   time.Time           `json:"since"`
	Last    time.Time           `json:"last"`

	Opinion   bool         `json:"opinion,omitempty"`  // accepting means no more second opinions here
	Next      *policy.Rule `json:"next,omitempty"`     // accepting means this stricter rule
	Harmless  int          `json:"harmless,omitempty"` // visitors who stand against it with something harmless
	Proposal  string       `json:"proposal,omitempty"`
	Advice    string       `json:"advice,omitempty"` // what the analyst thinks
	AdviceWhy string       `json:"advice_why,omitempty"`
}

// Change is a line in the log.
type Change struct {
	At      time.Time `json:"at"`
	Version int       `json:"version"`
	Rule    string    `json:"rule,omitempty"`
	What    string    `json:"what"`
	Why     string    `json:"why,omitempty"`
}

// open is what is known about a field without a rule: too few people send it, or
// it is always empty.
type open struct {
	Seen  policy.Groups `json:"seen"` // the signs they use
	Alone time.Time     `json:"alone,omitzero"`
	Quiet time.Time     `json:"quiet,omitzero"`
}

type state struct {
	Frozen   bool                 `json:"frozen,omitempty"`
	Rules    map[string]*Life     `json:"rules"`
	Known    map[string][]string  `json:"known,omitempty"`
	Open     map[string]*open     `json:"open,omitempty"` // fields without a rule
	Flags    map[string][]string  `json:"flags,omitempty"`
	Collapse []string             `json:"collapse,omitempty"`
	Apart    map[string]time.Time `json:"apart,omitempty"` // paths whose names must not be taken as data until then
	Held     map[string]*Held     `json:"held,omitempty"`
	Log      []Change             `json:"log,omitempty"`
	Trips    time.Time            `json:"trips,omitzero"` // breaker trips dealt with up to here
	Step     time.Time            `json:"step,omitzero"`
	Visitors int                  `json:"visitors,omitempty"` // in the last week
	Need     int                  `json:"need,omitempty"`
	Refused  learn.Refusals       `json:"refused"` // in the last week
	Caught   learn.Caught         `json:"caught"`

	Proposals  []Filed              `json:"proposals,omitempty"`
	Filed      int                  `json:"filed,omitempty"`      // for numbering
	Looked     time.Time            `json:"looked,omitzero"`      // when the analyst last went over the evidence
	Merged     []string             `json:"merged,omitempty"`     // paths merged on a proposal
	Bait       []string             `json:"bait,omitempty"`       // added on a proposal
	NoBait     []string             `json:"no_bait,omitempty"`    // and taken out
	NoTraps    []string             `json:"no_traps,omitempty"`   // the same for traps in pages and bait from the settings
	Exclusions []policy.Exclusion   `json:"exclusions,omitempty"` // added on a proposal
	Items      map[string]*limit    `json:"items,omitempty"`      // how much visitors may open
	Temporary  []Temporary          `json:"temporary,omitempty"`
	Added      map[string]time.Time `json:"added,omitempty"` // when bait and exclusions were

	fixed []string // pages whose limit the operator had set, in case the rest got lost
}

func newState() *state {
	return &state{Rules: map[string]*Life{}, Known: map[string][]string{}, Flags: map[string][]string{}, Held: map[string]*Held{}, Items: map[string]*limit{}, Apart: map[string]time.Time{}, Added: map[string]time.Time{}}
}

func loadState(path string) (*state, bool, error) {
	s := newState()
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, false, nil
	}
	if err == nil {
		err = json.Unmarshal(b, s)
	}
	if err != nil {
		return newState(), false, fmt.Errorf("%s: %w", path, err)
	}
	for k, l := range s.Rules {
		if l == nil {
			delete(s.Rules, k)
		}
	}
	if s.Added == nil {
		s.Added = map[string]time.Time{}
	}
	// Remarks of the external AI that openwaf used to ask.
	s.Proposals = slices.DeleteFunc(s.Proposals, func(f Filed) bool { return f.Kind == "note" || f.Kind == "advise" })
	return s, true, nil
}

// operator holds what the operator has decided. It has a file of its own, so
// that it outlives any trouble with the rest.
type operator struct {
	Frozen bool                 `json:"frozen,omitempty"`
	Pins   []string             `json:"pins,omitempty"`
	Alone  map[string]time.Time `json:"alone,omitempty"`  // fields without a second opinion, and until when
	Limits []string             `json:"limits,omitempty"` // pages whose limit they have set
}

func (s *state) decided() operator {
	o := operator{Frozen: s.Frozen}
	for _, k := range sortedKeys(s.Rules) {
		if s.Rules[k].Pinned {
			o.Pins = append(o.Pins, k)
		}
		if at := s.Rules[k].Alone; !at.IsZero() {
			if o.Alone == nil {
				o.Alone = map[string]time.Time{}
			}
			o.Alone[k] = at
		}
	}
	for _, page := range sortedKeys(s.Items) {
		if s.Items[page].Fixed {
			o.Limits = append(o.Limits, page)
		}
	}
	return o
}

func (s *state) obey(path string) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	var o operator
	if err == nil {
		err = json.Unmarshal(b, &o)
	}
	if err != nil {
		return err
	}
	s.Frozen, s.fixed = o.Frozen, o.Limits
	for k, l := range s.Rules {
		l.Pinned = slices.Contains(o.Pins, k)
		if at := o.Alone[k]; at.After(l.Alone) {
			l.Alone = at
		}
	}
	return nil
}

func writeJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err == nil {
		err = os.WriteFile(path+".tmp", b, 0o600)
	}
	if err == nil {
		err = os.Rename(path+".tmp", path)
	}
	return err
}

// widen returns the rule changed just enough to accept a value.
func widen(r policy.Rule, f features.Features) policy.Rule {
	if r.Seen != 0 {
		r.Seen |= policy.Groups(f.Classes)
	}
	r.Types = slices.Clone(r.Types)
	for range 4 { // a value can miss in more than one way
		switch v := r.Check(f); v.Kind {
		case "type":
			if !v.Risky && f.Type != features.Text && f.Type != features.URL {
				r.Types = append(r.Types, f.Type)
				continue
			}
			// It is text after all. Of the signs that code needs, allow those seen.
			r.Types = nil
			r.Allow = learn.Harmless&^policy.Groups(policy.Code) | policy.Groups(f.Classes)
			r.MaxLen = max(64, r.MaxLen, 2*f.Len)
		case "characters":
			r.Allow |= policy.Groups(f.Classes)
			r.Soft &^= policy.Groups(f.Classes)
			if r.Free { // only control characters get here, and those stay out
				return r
			}
		case "negative":
			r.Neg = true
		case "length":
			r.MaxLen = f.Len + max(2, f.Len/2)
		default:
			return r
		}
	}
	return r
}
