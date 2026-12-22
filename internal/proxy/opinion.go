package proxy

import (
	"net/http"
	"net/url"
	"slices"

	"openwaf/internal/backstop"
	"openwaf/internal/clients"
	"openwaf/internal/policy"
	"openwaf/internal/request"
)

const (
	critical   = 5 // points at which the attack rules are sure, by OWASP's own default
	maxOpinion = 5 // values of one request to ask about one by one
	maxDoubts  = 64
)

// secondOpinion asks the attack rules about values that are unusual for their
// field. The attack rules alone misjudge honest text now and then, and unusual
// alone may be the first customer from abroad, but both together are enough to
// refuse a request. That also protects fields whose rules aren't strict yet, and
// free text.
//
// They get to see nothing but the value in question, so that it isn't refused
// for something else in the request.
func (p *Proxy) secondOpinion(c *call, r *http.Request, in *request.Parsed) *refusal {
	if c.trusted {
		return nil
	}
	doubts := c.pol.Doubts(r.Method, in.Route, c.values, c.others...)
	if len(doubts) == 0 {
		return nil
	}
	ask := func(some []policy.Doubt) backstop.Result {
		only := &request.Parsed{Route: in.Route}
		for _, d := range some {
			f := in.Fields[d.At]
			if f.Loc == "path" {
				f.Loc = "query" // the attack rules know no other place for a loose value
			}
			only.Fields = append(only.Fields, f)
		}
		bare := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/"}, Header: http.Header{}}
		return p.backstop.Check(bare, only, c.id.IP.String(), func(rule int) bool { return c.pol.Excluded(rule, in.Route) })
	}
	// Usually there is one. Many are looked at together first, so that nobody can
	// hide an attack behind other oddities or keep us busy with them.
	if len(doubts) > maxOpinion && ask(doubts).Points < critical {
		return nil
	}
	for _, d := range doubts[:min(len(doubts), maxDoubts)] {
		res := ask([]policy.Doubt{d})
		if res.Points < critical {
			continue
		}
		m := policy.Mismatch{Rule: d.Rule, Rev: d.Rev, Kind: "attack", Risky: true, Mode: policy.Block}
		if i := slices.IndexFunc(c.ev.Mis, func(o policy.Mismatch) bool { return o.Rule == d.Rule }); i >= 0 {
			c.ev.Mis[i] = m
		} else {
			c.ev.Mis = append(c.ev.Mis, m)
		}
		c.ev.Rules, c.ev.Points = res.Rules, res.Points
		c.ev.Reasons = append(c.ev.Reasons, "second-opinion")
		p.tracker.Charge(c.id, clients.Evidence{Kind: "second-opinion", Points: 10, Cap: 4}, c.now)
		c.ev.After = p.standing(c).Stage
		return &refusal{action: "baseline", status: http.StatusForbidden}
	}
	return nil
}
