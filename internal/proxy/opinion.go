package proxy

import (
	"context"
	"math/rand/v2"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"openwaf/internal/backstop"
	"openwaf/internal/clients"
	"openwaf/internal/decoy"
	"openwaf/internal/features"
	"openwaf/internal/policy"
	"openwaf/internal/request"
)

const (
	critical    = 5       // points at which the attack rules are sure, by OWASP's own default
	opinionRoom = 4 << 10 // how much of a request they get to see, at about 10 ms per KB
	pieceSize   = 512
	around      = 64 // shown on each side of an unusual sign
	perAddress  = 2  // requests of one address looked at by them at a time
	opinionWait = 5 * time.Second
)

// How far the attack rules can be trusted with text that people write was
// measured in the test lab, on books and on made-up people. See docs/test-results.md.
var (
	// These take "; find", "time (as" or "Scan & Print" for commands. They misjudge
	// 1 in 100 passages of a book, and hardly any attack is found by them alone.
	// They count if what follows looks like a command, see reRuns.
	misleading = map[int]bool{932230: true, 932235: true, 932250: true, 932260: true, 932340: true, 932370: true, 932380: true}
	// These take phone numbers such as (76)/068-3810 for SQL now and then. They
	// count if there is more against the value.
	unsure = map[int]bool{932125: true, 941100: true, 942100: true}
)

var (
	// A quote and then what code goes on with.
	reBreaksOut = regexp.MustCompile(`(?i)['"]\s*\)*\s*(or\b|and\b|xor\b|union\b|having\b|order\b|group\b|limit\b|\|\||&&|;|--|#|=|<|>)`)
	// A command with an address, a file or an option after it.
	reRuns = regexp.MustCompile(`(^|[;&|\n(])\s*[a-z][a-z0-9.]*(\s+-\S+)*\s+(-|/|\S*[a-z0-9][./:][a-z0-9])`)
)

// without leaves out some rules. All of those are worth the same.
func without(res backstop.Result, some map[int]bool) backstop.Result {
	kept := slices.DeleteFunc(slices.Clone(res.Rules), func(rule int) bool { return some[rule] })
	return backstop.Result{Rules: kept, Points: max(0, res.Points-critical*(len(res.Rules)-len(kept)))}
}

// secondOpinion asks the attack rules about values that are unusual for their
// field. The attack rules alone misjudge honest text now and then, and unusual
// alone may be the first customer from abroad, but both together are enough to
// refuse a request. That also protects fields whose rules aren't strict yet, and
// free text.
//
// They get to see nothing but the value in question, not even the name of the
// field, so that it isn't refused for something else in the request.
func (p *Proxy) secondOpinion(c *call, r *http.Request, in *request.Parsed) *refusal {
	if c.trusted || p.cfg.Backstop.Mode == "off" {
		return nil
	}
	doubts := c.pol.Doubts(r.Method, in.Route, c.values, c.others...)
	if len(doubts) == 0 {
		return nil
	}
	who := c.id.Addr
	if c.ev.Est {
		who = c.id.Key // a regular doesn't wait for whoever else is at their address
	}
	done, ok := p.turns.wait(r.Context(), who)
	if !ok {
		return &refusal{"busy", http.StatusServiceUnavailable, c.now.Add(2 * time.Second)}
	}
	defer done()
	select { // leave processors free for forwarding, unless everyone is waiting
	case p.aside <- struct{}{}:
		defer func() { <-p.aside }()
	case <-time.After(100 * time.Millisecond):
	}

	// If there is more than fits, chance decides what they see, so that nobody
	// knows where to hide.
	rand.Shuffle(len(doubts), func(i, j int) { doubts[i], doubts[j] = doubts[j], doubts[i] })
	var pieces []string
	var whose []int
	room, all := opinionRoom, true
	for i, d := range doubts {
		if room <= 0 {
			all = false
			break
		}
		v := in.Fields
		if d.Place > 0 {
			v = in.Others[d.Place-1].Vars
		}
		some, whole := excerpt(v[d.At].Value, features.Classes(d.Signs), room)
		for _, s := range some {
			pieces, whose = append(pieces, s), append(whose, i)
			room -= len(s) + 16
		}
		all = all && whole
	}
	found := make([]backstop.Result, len(doubts))
	for i, res := range p.backstop.Judge(pieces, func(rule int) bool { return c.pol.Excluded(rule, in.Route) }) {
		f := &found[whose[i]]
		if !reRuns.MatchString(pieces[i]) {
			res = without(res, misleading)
		}
		if d := doubts[whose[i]]; !d.Hard && !d.Compares && !reBreaksOut.MatchString(pieces[i]) && !slices.ContainsFunc(res.Rules, func(rule int) bool { return !unsure[rule] }) {
			res = backstop.Result{}
		}
		f.Points = max(f.Points, res.Points)
		for _, rule := range res.Rules {
			if !slices.Contains(f.Rules, rule) {
				f.Rules = append(f.Rules, rule)
			}
		}
	}
	for i, d := range doubts {
		if res := found[i]; res.Points >= critical {
			return p.recognised(c, r, d, res)
		}
	}
	if !all {
		// Not even a regular is trusted blindly with that much, but nor is it a
		// reason to keep them out.
		c.ev.Reasons = append(c.ev.Reasons, "too-unusual")
		limit := 3
		if c.ev.Est {
			limit = 1
		}
		p.tracker.Charge(c.id, clients.Evidence{Kind: "too-unusual", Points: 5, Cap: limit}, c.now)
		c.ev.After = p.standing(c).Stage
	}
	return nil
}

// recognised refuses a request for a value that the attack rules know.
func (p *Proxy) recognised(c *call, r *http.Request, d policy.Doubt, res backstop.Result) *refusal {
	m := policy.Mismatch{Rule: d.Rule, Rev: d.Rev, Kind: "attack", Risky: true, Mode: policy.Block}
	if i := slices.IndexFunc(c.ev.Mis, func(o policy.Mismatch) bool { return o.Rule == m.Rule }); i >= 0 {
		c.ev.Mis[i] = m
	} else {
		c.ev.Mis = append(c.ev.Mis, m)
	}
	c.ev.Rules, c.ev.Points, c.ev.Foreign = res.Rules, res.Points, decoy.Foreign(r)
	c.ev.Reasons = append(c.ev.Reasons, "second-opinion")
	limit := 4
	if p.framed(c, r) {
		limit = 1
	}
	p.tracker.Charge(c.id, clients.Evidence{Kind: "second-opinion", Points: 10, Cap: limit}, c.now)
	c.ev.After = p.standing(c).Stage
	return &refusal{action: "baseline", status: http.StatusForbidden}
}

// framed reports whether another website may have made a regular's browser send
// a request, by an image for instance. Browsers leave our cookie out then, so a
// request that has it was meant, or its headers are made up.
func (p *Proxy) framed(c *call, r *http.Request) bool {
	return c.ev.Est && c.id.Kind == "addr" && decoy.Foreign(r)
}

// excerpt returns the parts of a value around the given signs, in pieces, or all
// of a short one. whole tells that nothing with such a sign was left out.
func excerpt(v string, signs features.Classes, room int) (pieces []string, whole bool) {
	if len(v) > pieceSize {
		v = strings.Join(strings.Fields(v), " ") // padding tells nothing
	}
	if len(v) <= 2*pieceSize && len(v) <= room {
		return []string{v}, true
	}
	type span struct{ from, to int }
	var spans []span
	if signs == 0 { // it is about the value as a whole
		spans = []span{{0, len(v)}}
	} else {
		features.Where(v, signs, func(at int) {
			from, to := max(0, at-around), min(len(v), at+around)
			if v[at] == '<' { // the whole tag
				if n := strings.IndexByte(v[at:min(len(v), at+2*pieceSize)], '>'); n > 0 {
					to = max(to, at+n+1)
				}
			}
			if n := len(spans); n > 0 && from <= spans[n-1].to && from >= spans[n-1].from {
				spans[n-1].to = max(to, spans[n-1].to)
				return
			}
			spans = append(spans, span{from, to})
		})
	}
	if len(spans) == 0 { // better too much than nothing
		spans = []span{{0, len(v)}}
	}
	for _, s := range spans {
		for from := s.from; ; from += pieceSize - around { // overlapping, so that no attack is cut in two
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

// turns lets each address have only so many at a time, so that one of them can't
// keep the others waiting.
type turns struct {
	mu sync.Mutex
	at map[string]*turn
}

type turn struct {
	slots chan struct{}
	users int
}

// wait returns once it is this address's turn, or not ok after a while.
func (t *turns) wait(ctx context.Context, addr string) (done func(), ok bool) {
	t.mu.Lock()
	if t.at == nil {
		t.at = map[string]*turn{}
	}
	x := t.at[addr]
	if x == nil {
		x = &turn{slots: make(chan struct{}, perAddress)}
		t.at[addr] = x
	}
	x.users++
	t.mu.Unlock()
	leave := func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if x.users--; x.users == 0 {
			delete(t.at, addr)
		}
	}
	timeout := time.NewTimer(opinionWait)
	defer timeout.Stop()
	select {
	case x.slots <- struct{}{}:
		return func() { <-x.slots; leave() }, true
	case <-ctx.Done():
	case <-timeout.C:
	}
	leave()
	return nil, false
}
