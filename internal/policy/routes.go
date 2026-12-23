package policy

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"openwaf/internal/features"
	"openwaf/internal/request"
)

const (
	maxRules      = 20_000
	maxMismatches = 16
	anySegment    = "{any}"
)

// Route is what is known about one kind of request.
type Route struct {
	Fields map[string]*Rule  `json:"fields,omitempty"` // "query:page", "form:email", "json:items[].qty"
	Known  []string          `json:"known,omitempty"`  // fields that belong here but have no rule yet
	Open   map[string]Groups `json:"open,omitempty"`   // the signs people use in some of those
	Params *Rule             `json:"params,omitempty"` // what an unknown field does; only its mode counts
	Path   *Rule             `json:"path,omitempty"`   // what a wrong value in the path does; only its mode counts
	Flags  []string          `json:"flags,omitempty"`  // oddities that are normal here
}

// Value is one field of a request.
type Value struct {
	Loc, Name string
	F         features.Features
	Loose     string // see request.Loosen; worked out from Name if empty
	Bare      bool   // see request.Field
}

// Place is another reading of an address, see request.Place.
type Place struct {
	Shape string
	Vars  []Value
}

// Mismatch is one way in which a request differs from normal.
type Mismatch struct {
	Rule  string `json:"rule"` // "POST /login|form:email"
	Rev   int    `json:"rev,omitempty"`
	Kind  string `json:"kind"`
	Risky bool   `json:"risky,omitempty"`
	Soft  bool   `json:"soft,omitempty"`
	Mode  Mode   `json:"mode"`
}

type node struct {
	kids   map[string]*node
	routes map[string]*compiled // by method
}

type compiled struct {
	name    string
	route   *Route
	known   map[string]bool
	byName  map[string][]ref // the same field, wherever it is sent
	byLoose map[string][]ref // and however its name is written
	body    Mode             // the strongest mode of any body field
	any     Mode             // the strongest mode of any field
}

type ref struct {
	key  string
	rule *Rule
}

var (
	reRoute    = regexp.MustCompile(`^[A-Z]{3,8} /\S{0,1000}$`)
	reField    = regexp.MustCompile(`^(query|form|json|path|filename):`)
	reCollapse = regexp.MustCompile(`^(/[^/*]+)*/\*$`)
)

// prepare checks the rules and builds what Check needs.
var underscores = strings.NewReplacer(".", "_", " ", "_")

func (p *Policy) prepare() error {
	p.root, p.collapse = &node{}, NewCollapser(p.Collapse)
	for _, c := range p.Collapse {
		if !reCollapse.MatchString(c) {
			return fmt.Errorf("collapse %q must be a path ending in /*", c)
		}
	}
	p.loose, p.looseCollapse = &node{}, Collapser{}
	for at := range p.collapse {
		p.looseCollapse[strings.ToLower(at)] = true
	}
	total := 0
	for name, r := range p.Routes {
		if !reRoute.MatchString(name) || r == nil {
			return fmt.Errorf("route %q must be a method and a path", name)
		}
		c := &compiled{name: name, route: r, known: map[string]bool{}, byName: map[string][]ref{}, byLoose: map[string][]ref{}, body: Learn, any: Learn}
		for key, rule := range r.Fields {
			if !reField.MatchString(key) || rule == nil {
				return fmt.Errorf("%s: field %q must start with where it is sent", name, key)
			}
			if err := rule.validate(); err != nil {
				return fmt.Errorf("%s: %s: %w", name, key, err)
			}
			loc, field, _ := strings.Cut(key, ":")
			if loc == "form" || loc == "json" {
				if Stronger(rule.Mode, c.body) {
					c.body = rule.Mode
				}
			}
			if Stronger(rule.Mode, c.any) {
				c.any = rule.Mode
			}
			if loc != "path" {
				c.byName[field] = append(c.byName[field], ref{name + "|" + key, rule})
				if l := request.Loosen(field); l != "" {
					c.byLoose[l] = append(c.byLoose[l], ref{name + "|" + key, rule})
				}
			}
			total++
		}
		for _, k := range r.Known {
			c.known[k] = true
		}
		for k := range r.Open {
			if !reField.MatchString(k) {
				return fmt.Errorf("%s: field %q must start with where it is sent", name, k)
			}
		}
		for what, rule := range map[string]*Rule{"params": r.Params, "path": r.Path} {
			if rule == nil {
				continue
			}
			if err := rule.validate(); err != nil {
				return fmt.Errorf("%s: %s: %w", name, what, err)
			}
		}
		if r.Params != nil && r.Params.Mode == Block {
			return fmt.Errorf("%s: unknown parameters can't be blocked, as links add them all the time", name)
		}
		method, path, _ := strings.Cut(name, " ")
		p.root.put(split(path), method, c)
		var plain []string
		for _, seg := range split(strings.ToLower(path)) {
			if seg != "" {
				plain = append(plain, seg)
			}
		}
		p.loose.put(plain, method, c)
	}
	if total > maxRules {
		return fmt.Errorf("%d field rules, at most %d are allowed", total, maxRules)
	}
	return nil
}

func (n *node) put(segs []string, method string, c *compiled) {
	for _, seg := range segs {
		if n.kids == nil {
			n.kids = map[string]*node{}
		}
		if n.kids[seg] == nil {
			n.kids[seg] = &node{}
		}
		n = n.kids[seg]
	}
	if n.routes == nil {
		n.routes = map[string]*compiled{}
	}
	if old := n.routes[method]; old == nil || c.name < old.name {
		n.routes[method] = c
	}
}

func split(path string) []string { return strings.Split(strings.TrimPrefix(path, "/"), "/") }

// Collapser replaces names that are data, such as those of products, by {any}.
type Collapser map[string]bool

func NewCollapser(paths []string) Collapser {
	c := Collapser{}
	for _, p := range paths {
		c[strings.TrimSuffix(p, "/*")] = true
	}
	return c
}

func (c Collapser) Apply(shape string) string {
	if len(c) == 0 {
		return shape
	}
	return "/" + strings.Join(c.segments(shape), "/")
}

func (c Collapser) segments(shape string) []string {
	segs := split(shape)
	if len(c) == 0 {
		return segs
	}
	at := ""
	for i, s := range segs {
		// {text} stays, since it may hold an attack; find decides about it.
		if c[at] && s != "" && s != "{text}" && s != "{more}" {
			segs[i] = anySegment
		}
		at += "/" + segs[i]
	}
	return segs
}

// find walks to the route a request belongs to. A segment that can't be a name
// or ID, where one belongs, still leads to that route, as a misfit.
func (n *node) find(segs []string, at int, value func(int) features.Features) (hit *node, misfit bool) {
	if at == len(segs) {
		if len(n.routes) == 0 {
			return nil, false
		}
		return n, false
	}
	if k := n.kids[segs[at]]; k != nil {
		if hit, misfit = k.find(segs, at+1, value); hit != nil {
			return hit, misfit
		}
	}
	if segs[at] != "{text}" {
		return nil, false
	}
	f := value(at)
	bad := f.Risky && f.Classes&features.Risky&^(features.Apostrophe|features.Everyday) != 0 // a page may be called O'Brien
	for _, slot := range []string{anySegment, "{int}", "{uuid}", "{token}"} {
		if slot != anySegment && !bad {
			// Where only numbers or IDs go, a word may be a new page, but anything
			// else has no place in an address. If text is normal there as well, it
			// may still be a new page, and a second opinion will tell.
			if !f.Risky && !misplaced(f) {
				break
			}
			bad = n.kids["{text}"] == nil
		}
		if k := n.kids[slot]; k != nil {
			if hit, misfit = k.find(segs, at+1, value); hit != nil {
				return hit, misfit || bad
			}
		}
	}
	return nil, false
}

// oddName reports whether a name in an address has signs that attacks need too.
func oddName(f features.Features) bool {
	return f.Risky || (f.Type == features.Text && f.Classes&symbols != 0)
}

// misplaced is suspicious for addresses, where words with spaces may simply be
// the name of a new file.
func misplaced(f features.Features) bool {
	return f.Type == features.Text && (f.Classes&symbols != 0 ||
		(f.Classes&letters != 0 && f.Classes&features.Space != 0 && f.Classes&features.Digit != 0))
}

// unreadable lists the oddities that keep a body from being checked.
var unreadable = []string{"oversize", "encoded_body", "bad_json", "bad_form", "bad_multipart", "unread_stream", "unparsed_body", "dup_type", "type_mismatch"}

// found is the page a request belongs to.
type found struct {
	*node
	misfit bool    // a part of the address has no place there
	vars   []Value // the variable parts of the reading of the address that fits
	place  int     // which reading that is: 0 as it was sent, or n for others[n-1]
}

// lookup finds the page a request belongs to, trying the address as it is and
// then the other things it may mean.
func (p *Policy) lookup(shape string, fields []Value, others []Place) (out found) {
	if p.root == nil || len(p.Routes) == 0 {
		return out
	}
	in := func(vars []Value) func(int) features.Features {
		return func(i int) (f features.Features) {
			at := strconv.Itoa(i)
			for _, v := range vars {
				if v.Loc == "path" && v.Name == at {
					f = v.F
				}
			}
			return f
		}
	}
	if n, misfit := p.root.find(p.collapse.segments(shape), 0, in(fields)); n != nil {
		return found{n, misfit, fields, 0}
	}
	for i, o := range others {
		segs := p.looseCollapse.segments(o.Shape)
		if o.Shape == "/" {
			segs = nil
		}
		if n, misfit := p.loose.find(segs, 0, in(o.Vars)); n != nil {
			return found{n, misfit, o.Vars, i + 1}
		}
	}
	return out
}

// BlocksBody reports whether a page has rules in force about its body, so that
// it can't be let through unread.
func (p *Policy) BlocksBody(method, shape string, fields []Value, others ...Place) bool {
	n := p.lookup(shape, fields, others)
	return n.node != nil && n.routes[method] != nil && n.routes[method].body == Block
}

// Check compares a request with what is normal. It returns the route the
// request belongs to, or "" if that isn't known, and every mismatch. others are
// further readings of the address, used if the first leads nowhere.
func (p *Policy) Check(method, shape string, fields []Value, flags []string, others ...Place) (string, []Mismatch) {
	n := p.lookup(shape, fields, others)
	if n.node == nil {
		return "", nil
	}
	if method == "HEAD" {
		method = "GET"
	}
	c := n.routes[method]
	var out []Mismatch
	add := func(m Mismatch, lenient bool) {
		if m.Soft && m.Mode == Block {
			m.Mode = Score
		}
		if lenient && !m.Risky && Stronger(m.Mode, Shadow) {
			m.Mode = Shadow
		}
		if m.Mode == Learn {
			return
		}
		for i := range out {
			if o := &out[i]; o.Rule == m.Rule && o.Kind == m.Kind && o.Rev == m.Rev {
				if Stronger(m.Mode, o.Mode) || (m.Mode == o.Mode && m.Risky && !o.Risky) {
					*o = m
				}
				return
			}
		}
		if len(out) < maxMismatches {
			out = append(out, m)
			return
		}
		for i := range out { // full: keep what matters most
			if Stronger(m.Mode, out[i].Mode) {
				out[i] = m
				return
			}
		}
	}
	check := func(key string, r *Rule, f features.Features) {
		if got := r.Check(f); got.Kind != "" {
			add(Mismatch{Rule: key, Rev: r.Rev, Kind: got.Kind, Risky: got.Risky, Soft: got.Soft, Mode: r.Mode}, r.Lenient)
		}
		if r.Next != nil {
			if got := r.Next.Check(f); got.Kind != "" {
				add(Mismatch{Rule: key, Rev: r.Next.Rev, Kind: got.Kind, Risky: got.Risky, Soft: got.Soft, Mode: Shadow}, false)
			}
		}
	}
	if n.misfit {
		owner := c
		if owner == nil {
			owner = n.first()
		}
		if r := owner.route.Path; r != nil {
			add(Mismatch{Rule: owner.name + "|path", Rev: r.Rev, Kind: "type", Risky: true, Mode: r.Mode}, false)
		}
	}
	if c != nil {
		for _, v := range n.vars {
			if r := c.route.Fields["path:"+v.Name]; v.Loc == "path" && r != nil {
				check(c.name+"|path:"+v.Name, r, v.F)
			}
		}
	}
	for _, v := range fields {
		if v.Loc == "file" || v.Loc == "path" {
			continue
		}
		key := v.Loc + ":" + v.Name
		if c != nil {
			if r := c.route.Fields[key]; r != nil {
				check(c.name+"|"+key, r, v.F)
				continue
			}
		}
		if v.Loc == "filename" && c != nil && c.known[key] {
			continue
		}
		// The same field sent another way is held to the same rule, since many
		// apps read it from wherever it turns up and however it is written.
		if m, lenient, found := elsewhere(n.node, c, v); found {
			if m.Kind != "" {
				add(m, lenient)
			}
			continue
		}
		if c != nil && c.route.Params != nil && !c.known[key] {
			// Links add parameters all the time, so there is nothing risky about
			// one, whatever it holds.
			add(Mismatch{Rule: c.name + "|params", Rev: c.route.Params.Rev, Kind: "unknown", Mode: c.route.Params.Mode}, false)
		}
	}
	if c == nil {
		return "", out
	}
	for _, fl := range flags {
		if slices.Contains(c.route.Flags, fl) {
			continue
		}
		if fl == "too_many_fields" {
			add(Mismatch{Rule: c.name + "|body", Kind: fl, Risky: true, Mode: c.any}, false)
		} else if slices.Contains(unreadable, fl) {
			add(Mismatch{Rule: c.name + "|body", Kind: fl, Risky: true, Mode: c.body}, false)
		}
	}
	return c.name, out
}

// Odd reports whether any of the oddities is unusual for the page.
func (p *Policy) Odd(method, shape string, fields []Value, flags []string, others ...Place) bool {
	if len(flags) == 0 {
		return false
	}
	n := p.lookup(shape, fields, others)
	if n.node == nil || n.routes[method] == nil {
		return true
	}
	return slices.ContainsFunc(flags, func(f string) bool { return !slices.Contains(n.routes[method].route.Flags, f) })
}

// first returns some route of the node, always the same one.
func (n *node) first() *compiled {
	var best *compiled
	for _, c := range n.routes {
		if best == nil || c.name < best.name {
			best = c
		}
	}
	return best
}

// elsewhere finds the rule for a field that has none under its own name and
// place: sent another way, by another method, or with its name written
// differently.
func elsewhere(n *node, own *compiled, v Value) (m Mismatch, lenient, found bool) {
	refs, inside := n.rulesFor(own, v)
	for _, r := range refs {
		got := r.rule.Check(v.F)
		if inside {
			got = Verdict{Kind: "structure", Risky: got.Risky || strings.Contains(v.loose(), "$")}
		}
		if v.Loc == "filename" && v.Bare && !strings.Contains(r.key, "|filename:") { // a file where text belongs: some apps read it as such
			got = Verdict{Kind: "structure", Risky: true}
		}
		if got.Kind == "" {
			return Mismatch{}, false, true
		}
		if !found || Stronger(r.rule.Mode, m.Mode) || (r.rule.Mode == m.Mode && r.key < m.Rule) {
			m = Mismatch{Rule: r.key, Rev: r.rule.Rev, Kind: got.Kind, Risky: got.Risky, Soft: got.Soft, Mode: r.rule.Mode}
			lenient = r.rule.Lenient
		}
		found = true
	}
	return m, lenient, found
}

func (v *Value) loose() string {
	if v.Loose == "" {
		return request.Loosen(v.Name)
	}
	return v.Loose
}

// rulesFor finds the rules a field without one of its own is held to. inside
// tells that it is part of an object where a single value belongs.
func (n *node) rulesFor(own *compiled, v Value) (refs []ref, inside bool) {
	loose := v.Loose
	if loose == "" {
		loose = request.Loosen(v.Name)
	}
	pick := func(all func(*compiled) []ref) []ref {
		from := all
		if v.Loc == "form" { // what is in a file doesn't have to look like the name of one
			from = func(c *compiled) []ref {
				return slices.DeleteFunc(slices.Clone(all(c)), func(r ref) bool { return strings.Contains(r.key, "|filename:") })
			}
		}
		if own != nil {
			if refs := from(own); len(refs) > 0 {
				return refs
			}
		}
		var refs []ref
		for _, c := range n.routes {
			if c != own {
				refs = append(refs, from(c)...)
			}
		}
		return refs
	}
	refs = pick(func(c *compiled) []ref { return c.byName[v.Name] })
	if len(refs) == 0 && loose != "" {
		refs = pick(func(c *compiled) []ref { return c.byLoose[loose] })
		if len(refs) == 0 { // PHP turns dots and spaces into underscores
			under := underscores.Replace(loose)
			refs = pick(func(c *compiled) []ref { return c.byLoose[under] })
		}
	}
	for at := loose; len(refs) == 0; {
		// An object where a single value belongs: page[$gt]=
		i := strings.LastIndexByte(at, '.')
		if i < 0 {
			return nil, false
		}
		at, inside = at[:i], true
		refs = pick(func(c *compiled) []ref { return c.byLoose[at] })
	}
	return refs, inside
}

// Doubt is a value worth a second opinion.
type Doubt struct {
	Rule  string
	Rev   int
	Place int // the reading of the address it is from: 0 as sent, or n for others[n-1]
	At    int // its place among the values there
	Unusual
}

// Doubts lists the values of a request that are unusual enough to ask the
// attack rules about. Fields nobody has sent before aren't: links add new ones
// all the time.
func (p *Policy) Doubts(method, shape string, fields []Value, others ...Place) (out []Doubt) {
	n := p.lookup(shape, fields, others)
	if n.node == nil {
		return nil
	}
	if method == "HEAD" {
		method = "GET"
	}
	c := n.routes[method]
	owner := c
	if owner == nil {
		owner = n.first()
	}
	for i, v := range n.vars {
		if v.Loc != "path" {
			continue
		}
		if r := owner.route.Fields["path:"+v.Name]; r != nil {
			if u, yes := r.Doubts(v.F); yes {
				out = append(out, Doubt{owner.name + "|path:" + v.Name, r.Rev, n.place, i, u})
			}
		} else if r := owner.route.Path; r != nil && !r.Alone && Stronger(r.Mode, Shadow) && oddName(v.F) {
			out = append(out, Doubt{owner.name + "|path", r.Rev, n.place, i, Unusual{Signs: Groups(v.F.Classes) &^ Plain, Compares: v.F.Classes&features.Equals != 0}})
		}
	}
	for i, v := range fields {
		if v.Loc == "file" {
			continue
		}
		if v.Loc == "path" {
			// The reading that fits may have left something out, such as what comes
			// after a semicolon, and the app gets the address as it was sent.
			if r := owner.route.Path; n.place > 0 && r != nil && !r.Alone && Stronger(r.Mode, Shadow) && oddName(v.F) {
				out = append(out, Doubt{owner.name + "|path", r.Rev, 0, i, Unusual{Signs: Groups(v.F.Classes) &^ Plain, Compares: v.F.Classes&features.Equals != 0}})
			}
			continue
		}
		key := v.Loc + ":" + v.Name
		if c != nil {
			if r := c.route.Fields[key]; r != nil {
				if u, yes := r.Doubts(v.F); yes {
					out = append(out, Doubt{c.name + "|" + key, r.Rev, 0, i, u})
				}
				continue
			}
		}
		refs, _ := n.rulesFor(c, v)
		var first *Doubt
		for _, r := range refs {
			if !Stronger(r.rule.Mode, Shadow) {
				continue // has no say yet
			}
			u, yes := r.rule.Doubts(v.F)
			if !yes {
				first = nil
				break
			}
			if first == nil {
				first = &Doubt{r.key, r.rule.Rev, 0, i, u}
			}
		}
		if first != nil {
			out = append(out, *first)
		}
		if len(refs) > 0 || c == nil || c.route.Params == nil {
			continue
		}
		// No rule: too few people send it to make one, or it is always empty.
		if seen, ok := c.route.Open[key]; ok {
			open := Rule{Mode: c.route.Params.Mode, Free: true, Seen: seen}
			if u, yes := open.Doubts(v.F); yes {
				out = append(out, Doubt{c.name + "|" + key, 0, 0, i, u})
			}
		}
	}
	return out
}
