package proxy

import (
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"

	"openwaf/internal/backstop"
	"openwaf/internal/clients"
	"openwaf/internal/decoy"
	"openwaf/internal/features"
	"openwaf/internal/policy"
	"openwaf/internal/request"
)

const (
	critical    = 5       // points at which the attack rules are sure, by OWASP's own default
	opinionRoom = 4 << 10 // how much of a request they get to see, at about 5 ms per KB
	maxDoubts   = 64      // values they get to see
	pieceSize   = 512
	around      = 64 // shown on each side of an unusual sign
)

// How far the attack rules can be trusted with text that people write was
// measured in the test lab, on books and on made-up people. See docs/test-results.md.
var (
	// These take "; find" or "time (as" for commands. They misjudge 1 in 100
	// passages of a book, and hardly any attack is found by them alone.
	misleading = map[int]bool{932230: true, 932235: true, 932250: true, 932380: true}
	// These take phone numbers such as (76)/068-3810 for SQL now and then. They
	// count if another rule agrees, or if the learned rule rejects the value.
	unsure = map[int]bool{932125: true, 941100: true, 942100: true}
)

// question is a value to ask the attack rules about, or the parts of it that
// matter.
type question struct {
	policy.Doubt
	parts []request.Field
}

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
	select { // leave processors free for forwarding
	case p.aside <- struct{}{}:
		defer func() { <-p.aside }()
	case <-r.Context().Done():
		return nil
	}
	// If there is more than fits, chance decides what they see, so that nobody
	// knows where to hide.
	rand.Shuffle(len(doubts), func(i, j int) { doubts[i], doubts[j] = doubts[j], doubts[i] })
	room, all := opinionRoom, len(doubts) <= maxDoubts
	var ask []question
	for _, d := range doubts[:min(len(doubts), maxDoubts)] {
		if room <= 0 {
			all = false
			break
		}
		f := in.Fields[d.At]
		if f.Loc == "path" {
			f.Loc = "query" // the attack rules know no other place for a loose value
		}
		pieces, whole := excerpt(f.Value, features.Classes(d.Signs), room)
		q := question{Doubt: d}
		for _, v := range pieces {
			f.Value = v
			q.parts = append(q.parts, f)
			room -= len(v) + 16
		}
		ask, all = append(ask, q), all && whole
	}
	foreign := decoy.Foreign(r)
	charge := func(points float64, limit int) {
		// Another website can make a regular's browser send anything. That is no
		// reason to block them.
		if foreign && c.ev.Est {
			limit = min(limit, 1)
		}
		p.tracker.Charge(c.id, clients.Evidence{Kind: "second-opinion", Points: points, Cap: limit}, c.now)
		c.ev.After = p.standing(c).Stage
	}
	guilty, res := p.guilty(c, in.Route, ask)
	if guilty == nil {
		if !all {
			c.ev.Reasons = append(c.ev.Reasons, "too-unusual")
			charge(5, 3)
		}
		return nil
	}
	m := policy.Mismatch{Rule: guilty.Rule, Rev: guilty.Rev, Kind: "attack", Risky: true, Mode: policy.Block}
	if i := slices.IndexFunc(c.ev.Mis, func(o policy.Mismatch) bool { return o.Rule == m.Rule }); i >= 0 {
		c.ev.Mis[i] = m
	} else {
		c.ev.Mis = append(c.ev.Mis, m)
	}
	c.ev.Rules, c.ev.Points, c.ev.Foreign = res.Rules, res.Points, foreign
	c.ev.Reasons = append(c.ev.Reasons, "second-opinion")
	charge(10, 4)
	return &refusal{action: "baseline", status: http.StatusForbidden}
}

// guilty finds a value that the attack rules recognise. They look at all of them
// together first, which costs no more than looking at one of that size.
func (p *Proxy) guilty(c *call, route string, ask []question) (*question, backstop.Result) {
	if len(ask) == 0 {
		return nil, backstop.Result{}
	}
	only, hard := &request.Parsed{Route: route}, false
	for _, q := range ask {
		only.Fields = append(only.Fields, q.parts...)
		hard = hard || q.Hard
	}
	bare := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/"}, Header: http.Header{}}
	res := p.backstop.Check(bare, only, c.id.IP.String(), func(rule int) bool { return misleading[rule] || c.pol.Excluded(rule, route) })
	if res.Points < critical || (!hard && !slices.ContainsFunc(res.Rules, func(rule int) bool { return !unsure[rule] })) {
		return nil, res
	}
	if len(ask) == 1 {
		return &ask[0], res
	}
	for _, half := range [][]question{ask[:len(ask)/2], ask[len(ask)/2:]} {
		if q, res := p.guilty(c, route, half); q != nil {
			return q, res
		}
	}
	return nil, res
}

// excerpt returns the parts of a value around the given signs, in pieces the
// attack rules check whole, or all of a short one. whole tells that nothing
// with such a sign was left out.
func excerpt(v string, signs features.Classes, room int) (pieces []string, whole bool) {
	if len(v) <= 2*pieceSize && len(v) <= room {
		return []string{v}, true
	}
	if signs == 0 { // it is about the value as a whole
		signs = features.Classes(policy.Code) | features.Paren
	}
	type span struct{ from, to int }
	var spans []span
	features.Where(v, signs, func(at int) {
		from, to := max(0, at-around), min(len(v), at+around)
		if n := len(spans); n > 0 && from <= spans[n-1].to && from >= spans[n-1].from {
			spans[n-1].to = max(to, spans[n-1].to)
			return
		}
		spans = append(spans, span{from, to})
	})
	if len(spans) == 0 {
		return []string{v[:min(len(v), 2*pieceSize, room)]}, true
	}
	for _, s := range spans {
		for from := s.from; from < s.to; from += pieceSize - around { // overlapping, so that no attack is cut in two
			pieces = append(pieces, v[from:min(from+pieceSize, s.to)])
			if from+pieceSize >= s.to {
				break
			}
		}
	}
	rand.Shuffle(len(pieces), func(i, j int) { pieces[i], pieces[j] = pieces[j], pieces[i] })
	for i, s := range pieces {
		if room -= len(s) + 16; room < 0 && i > 0 {
			return pieces[:i], false
		}
	}
	return pieces, true
}
