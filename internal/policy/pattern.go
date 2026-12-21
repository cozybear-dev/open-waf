package policy

import (
	"fmt"
	"time"

	"openwaf/internal/features"
)

const maxPatterns = 50

// Pattern is a rule for the time being against one kind of attack. It names
// signs that turn up together in the attack and not in normal use.
type Pattern struct {
	ID      string    `json:"id"`
	Page    string    `json:"page,omitempty"`  // "POST /comments"; empty for every page
	Field   string    `json:"field,omitempty"` // "form:text"; empty for every field
	Signs   Groups    `json:"signs"`           // all of these have to be there
	MinLen  int       `json:"min_len,omitempty"`
	Mode    Mode      `json:"mode"`
	Expires time.Time `json:"expires"`
}

// Fits reports whether a value on a page shows the pattern.
func (p *Pattern) Fits(page, field string, f features.Features) bool {
	return (p.Page == "" || p.Page == page) && (p.Field == "" || p.Field == field) &&
		Groups(f.Classes)&p.Signs == p.Signs && f.Len >= p.MinLen
}

func (p *Pattern) validate() error {
	switch {
	case p.ID == "":
		return fmt.Errorf("a temporary rule needs a name")
	case p.Signs&Groups(features.Risky) == 0:
		return fmt.Errorf("temporary rule %s has no sign of an attack", p.ID)
	case p.Expires.IsZero():
		return fmt.Errorf("temporary rule %s has no end", p.ID)
	case p.Mode != Shadow && p.Mode != Score && p.Mode != Block:
		return fmt.Errorf("temporary rule %s: unknown mode %q", p.ID, p.Mode)
	}
	return nil
}

// Matches returns the temporary rules a request fits. page is the route that
// Check found, or empty.
func (p *Policy) Matches(now time.Time, page string, fields []Value) (out []Mismatch) {
	for i := range p.Temporary {
		t := &p.Temporary[i]
		if !now.Before(t.Expires) {
			continue
		}
		for _, v := range fields {
			if v.Loc != "file" && t.Fits(page, v.Loc+":"+v.Name, v.F) {
				out = append(out, Mismatch{Rule: "pattern|" + t.ID, Kind: "pattern", Risky: true, Mode: t.Mode})
				break
			}
		}
	}
	return out
}
