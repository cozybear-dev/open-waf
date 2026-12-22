package proxy

import (
	"net/http"
	"slices"
	"strings"

	"openwaf/internal/clients"
	"openwaf/internal/decoy"
	"openwaf/internal/policy"
	"openwaf/internal/request"
)

// judge compares a request with the learned baseline. It notes every mismatch,
// charges the client, and returns a refusal if a rule in block mode says so.
func (p *Proxy) judge(c *call, r *http.Request, in *request.Parsed, d *clients.Decision) *refusal {
	route, mis := c.pol.Check(r.Method, in.Route, c.values, in.Ambiguities, c.others...)
	mis = append(mis, c.pol.Matches(c.now, route, c.values)...)
	if route != "" && d.Established {
		p.breaker.Seen(route, c.id.Key, c.now)
	}
	if len(mis) == 0 {
		return nil
	}
	releasing := p.breaker.Releasing(c.now)
	var block, risky, hard, known bool // hard: more than a tolerated character; known: about a field we know
	mode := policy.Shadow
	for i := range mis {
		m := &mis[i]
		switch {
		case c.trusted, // here to show us what is normal
			!m.Risky && p.breaker.Open(m.Rule, m.Rev),
			releasing && m.Kind == "unknown":
			m.Mode = policy.Shadow
		}
		if m.Mode == policy.Shadow {
			continue
		}
		if policy.Stronger(m.Mode, mode) {
			mode = m.Mode
		}
		block = block || m.Mode == policy.Block
		hard = hard || !m.Soft
		known = known || m.Kind != "unknown"
		risky = risky || (m.Risky && !m.Soft)
	}
	c.ev.Mis = mis
	if mode == policy.Shadow {
		return nil
	}
	c.ev.Reasons = append(c.ev.Reasons, "baseline")

	// New but harmless things can't get a visitor blocked.
	ev := clients.Evidence{Kind: "baseline", Points: 1, Cap: 2}
	switch {
	case risky && block:
		ev.Points, ev.Cap = 10, 4
	case risky:
		ev.Points, ev.Cap = 5, 3
	case !hard, !known:
		ev.Cap = 1
	case block:
		ev.Points = 2
	}
	if d.Established && (!risky || decoy.Foreign(r)) { // another website may have made their browser send it
		ev.Cap = 1
	}
	p.tracker.Charge(c.id, ev, c.now)
	*d = p.standing(c)
	c.ev.After = d.Stage

	if block {
		if d.Established && !slices.ContainsFunc(mis, func(m policy.Mismatch) bool { return m.Mode == policy.Block && m.Risky }) {
			for _, m := range mis {
				// The same field on another page or by another method says nothing
				// about whether the rule fits its own page.
				if m.Mode == policy.Block && strings.HasPrefix(m.Rule, route+"|") {
					p.breaker.Refused(m.Rule, m.Rev, route, c.id.Key, c.id.Net, c.now)
				}
			}
		}
		return &refusal{action: "baseline", status: http.StatusForbidden}
	}
	if d.Stage >= 3 && known {
		return &refusal{action: "strict", status: http.StatusForbidden}
	}
	return nil
}

// standing is the client's stage, with trusted sources always established.
func (p *Proxy) standing(c *call) clients.Decision {
	d := p.tracker.Decide(c.id, c.now)
	d.Established = d.Established || c.trusted
	return d
}
