// Package learn boils event logs down to evidence of what is normal, and turns
// that evidence into rules.
package learn

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	"openwaf/internal/events"
	"openwaf/internal/features"
	"openwaf/internal/policy"
)

// Period is the time one digest covers.
const Period = 6 * time.Hour

const (
	keep       = 30 * 24 * time.Hour
	maxRoutes  = 3000 // per digest
	maxFields  = 300  // per route
	maxMisses  = 300  // per rule and digest
	maxFlagged = 50   // clients noted per oddity
	maxOwn     = 60   // new fields one client can add to a route
	missEach   = 3    // mismatches noted per client, rule and digest
	missPerNet = 12
	maxAskers  = 30 // clients noted for an address the app doesn't have
	others     = -1 // stands for any beyond that
	digestName = "20060102T15"
)

// digest is what remains of the events of one period. Clients are kept apart,
// so that one found to be an attacker can be left out later.
type digest struct {
	digestHead
	Clients []client          `json:"clients"`
	Routes  map[string]*route `json:"routes"` // by method and shape
	Lost    map[string][]int  `json:"lost"`   // addresses the app didn't know, with some of those who asked
	Items   map[string]*items `json:"items"`  // how much of a page visitors went through

	byKey map[string]int
	added map[string]int // new fields by route and client
}

type digestHead struct {
	Start time.Time `json:"start"`
	// Segments that are counted here, each with every period it has events in.
	Done map[string][]time.Time `json:"done"`
	// How many askers for a missing address are noted; 0 in files from when
	// there could be five and no word of any others.
	Askers int `json:"askers,omitempty"`
	// Which groups of characters were told apart; 0 is from before Markup and Call.
	Signs int `json:"signs,omitempty"`
}

type client struct {
	Key     string   `json:"k"`
	Addr    string   `json:"a"`
	Net     string   `json:"n"`
	OK      int      `json:"ok,omitempty"`
	Est     bool     `json:"e,omitempty"`
	Trusted bool     `json:"t,omitempty"`
	Bad     bool     `json:"b,omitempty"`
	Alarm   bool     `json:"alarm,omitempty"` // set off an attack rule
	Refused int      `json:"x,omitempty"`     // requests turned away
	Decoys  []string `json:"d,omitempty"`

	// The kinds of risky value it was refused for. Trying one after another is
	// what attackers do. Second opinions don't count, or a regular who is misjudged
	// three times would no longer be heard.
	Tried []features.Classes `json:"r,omitempty"`
}

type route struct {
	N       int                      `json:"n"`
	Page    bool                     `json:"p,omitempty"` // answered with content, not only redirects
	Clients map[int]uint8            `json:"c"`           // who came, and in which hours
	Fields  map[string]map[int]*seen `json:"f,omitempty"` // what they sent
	Count   map[string]map[int]int   `json:"v,omitempty"` // requests per field and policy version; "" is the route itself
	Flags   map[string][]int         `json:"o,omitempty"`
	Misses  map[string][]miss        `json:"m,omitempty"` // by rule and revision
	Hits    []hit                    `json:"k,omitempty"` // requests that tripped the attack rules
}

type hit struct {
	C     int               `json:"c"`
	Rules []int             `json:"r"`
	Field string            `json:"f,omitempty"`
	F     features.Features `json:"v"`
	T     time.Time         `json:"t,omitzero"`
}

type seen struct {
	Hours  uint8            `json:"h"`
	Types  uint16           `json:"t"`
	Groups features.Classes `json:"g,omitempty"`
	Max    int              `json:"x,omitempty"`
	Neg    bool             `json:"n,omitempty"`
}

type miss struct {
	C       int               `json:"c"`
	Kind    string            `json:"k"`
	Risky   bool              `json:"r,omitempty"`
	Soft    bool              `json:"s,omitempty"`
	Mode    policy.Mode       `json:"m"`
	OK      bool              `json:"ok,omitempty"` // the app got it and accepted it
	Blocked bool              `json:"b,omitempty"`
	T       time.Time         `json:"t"`
	F       features.Features `json:"f"`
	Clear   bool              `json:"clear,omitempty"` // the attack rules looked at the request too and found nothing
	Foreign bool              `json:"fr,omitempty"`    // may have been sent by another website
}

func newDigest(start time.Time) *digest {
	return &digest{digestHead: digestHead{start, map[string][]time.Time{}, maxAskers, 1}, Routes: map[string]*route{}, Lost: map[string][]int{}, Items: map[string]*items{}, byKey: map[string]int{}, added: map[string]int{}}
}

func (d *digest) client(e *events.Event) int {
	i, ok := d.byKey[e.Client]
	if !ok {
		i = len(d.Clients)
		d.byKey[e.Client] = i
		d.Clients = append(d.Clients, client{Key: e.Client, Addr: e.Addr, Net: e.Net})
	}
	return i
}

func accepted(e *events.Event) bool { return e.Action == "pass" && e.Status >= 200 && e.Status < 400 }

// add counts one event.
func (d *digest) add(e *events.Event, shape string) {
	ci := d.client(e)
	c := &d.Clients[ci]
	c.Est, c.Trusted, c.Alarm = c.Est || e.Est, c.Trusted || e.Trusted, c.Alarm || len(e.Rules) > 0
	for _, r := range e.Reasons {
		if strings.HasPrefix(r, "decoy") {
			c.Bad = true
			if !slices.Contains(c.Decoys, r) && len(c.Decoys) < 5 {
				c.Decoys = append(c.Decoys, r)
			}
		}
	}
	if e.Refused() {
		c.Refused++
	}
	ok := accepted(e)
	if ok && e.Points < 5 { // attacks that get through don't earn anyone a good name
		c.OK++
	}
	d.opened(e, ci)
	if e.Status == 404 || e.Status == 410 {
		d.lost(strings.ToLower(shape), ci)
	}
	// Only answers the app was happy with teach, and only from clients nothing
	// serious speaks against. Stage 1 takes no more than a few new parameters,
	// which is just what a new version of the app looks like. The attack rules misjudge some honest text, so they don't
	// silence someone who is established.
	teaches := ok && (e.Trusted || (e.Stage <= 1 && (e.Points < 5 || e.Est)))
	if !teaches && len(e.Mis) == 0 && len(e.Rules) == 0 {
		return
	}
	name := e.Method + " " + shape
	r := d.Routes[name]
	if r == nil {
		if len(d.Routes) >= maxRoutes && !d.makeRoom() {
			return
		}
		r = &route{Clients: map[int]uint8{}, Fields: map[string]map[int]*seen{}, Count: map[string]map[int]int{}, Flags: map[string][]int{}, Misses: map[string][]miss{}}
		d.Routes[name] = r
	}
	for _, m := range e.Mis {
		key := fmt.Sprintf("%s#%d", m.Rule, m.Rev)
		what := miss{ci, m.Kind, m.Risky, m.Soft, m.Mode, ok, e.Action == "baseline", e.T, culprit(e, m.Rule), len(e.Rules) == 0 && (e.Action == "pass" || e.Checked), e.Foreign}
		if list := r.Misses[key]; d.room(len(list), func(i int) int { return list[i].C }, ci) {
			r.Misses[key] = append(r.Misses[key], what)
		}
		if what.Blocked && m.Risky && !m.Soft && m.Kind != "pattern" && m.Kind != "attack" && !slices.Contains(c.Tried, what.F.Classes) && len(c.Tried) < 5 {
			c.Tried = append(c.Tried, what.F.Classes)
		}
	}
	if len(e.Rules) > 0 {
		rules := slices.Compact(slices.Sorted(slices.Values(e.Rules)))
		for _, f := range suspicious(e, r) {
			if d.room(len(r.Hits), func(i int) int { return r.Hits[i].C }, ci) {
				r.Hits = append(r.Hits, hit{ci, rules, f.Loc + ":" + f.Name, f.Features, e.T})
			}
		}
	}
	if !teaches {
		return
	}
	hour := uint8(1) << min(5, int(max(0, e.T.Sub(d.Start))/time.Hour))
	r.N++
	r.Page = r.Page || e.Status < 300
	r.Clients[ci] |= hour
	count := func(field string) {
		if r.Count[field] == nil {
			r.Count[field] = map[int]int{}
		}
		r.Count[field][e.Policy]++
	}
	count("")
	for _, fl := range e.Amb {
		if l := r.Flags[fl]; len(l) < maxFlagged && !slices.Contains(l, ci) {
			r.Flags[fl] = append(l, ci)
		}
	}
	counted := map[string]bool{}
	for i := range e.Fields {
		f := &e.Fields[i]
		// A number or ID in the path is described by the route itself.
		if f.Loc == "file" || (f.Loc == "path" && !isText(shape, f.Name)) {
			continue
		}
		key := f.Loc + ":" + f.Name
		who := r.Fields[key]
		if who == nil {
			own := name + "|" + e.Client
			if d.added[own] >= maxOwn || (len(r.Fields) >= maxFields && !d.dropField(r)) {
				continue
			}
			d.added[own]++
			who = map[int]*seen{}
			r.Fields[key] = who
		}
		s := who[ci]
		if s == nil {
			s = &seen{}
			who[ci] = s
		}
		s.Hours |= hour
		s.Types |= typeBit(f.Type)
		s.Groups |= f.Classes
		s.Max = max(s.Max, f.Len)
		s.Neg = s.Neg || f.Neg
		if !counted[key] {
			counted[key] = true
			count(key)
		}
	}
}

func isText(shape, at string) bool {
	segs := strings.Split(strings.TrimPrefix(shape, "/"), "/")
	i, err := strconv.Atoi(at)
	return err == nil && i < len(segs) && segs[i] == "{text}"
}

func typeBit(t features.Type) uint16 { return 1 << max(0, slices.Index(features.Types, t)) }

// suspicious finds the values that may have tripped an attack rule. Fields that
// others use as well go first, so that nobody can hide one behind junk.
func suspicious(e *events.Event, r *route) (out []events.Field) {
	for _, f := range e.Fields {
		if f.Loc != "file" {
			f.Hash = ""
			out = append(out, f)
		}
	}
	if slices.ContainsFunc(out, func(f events.Field) bool { return f.Risky }) {
		out = slices.DeleteFunc(out, func(f events.Field) bool { return !f.Risky })
	}
	slices.SortStableFunc(out, func(a, b events.Field) int {
		if d := len(r.Fields[b.Loc+":"+b.Name]) - len(r.Fields[a.Loc+":"+a.Name]); d != 0 {
			return d
		}
		return b.Len - a.Len
	})
	if len(out) == 0 {
		return []events.Field{{}}
	}
	return out[:min(len(out), 3)]
}

// culprit finds the value a mismatch is about: the riskiest, then the longest.
func culprit(e *events.Event, rule string) (out features.Features) {
	_, field, _ := strings.Cut(rule, "|")
	_, name, isField := strings.Cut(field, ":")
	for i := range e.Fields {
		f := &e.Fields[i]
		if isField && f.Name != name {
			continue
		}
		if out.Type == "" || (f.Risky && !out.Risky) || (f.Risky == out.Risky && f.Len > out.Len) {
			out = f.Features
		}
	}
	out.Hash = ""
	return out
}

// lost notes who asked for an address that isn't there. If real visitors do, a
// link is broken somewhere, and the address is no bait.
func (d *digest) lost(at string, ci int) {
	l, known := d.Lost[at]
	if slices.Contains(l, ci) {
		return
	}
	if !known && len(d.Lost) >= maxRoutes {
		for k, who := range d.Lost {
			if !slices.ContainsFunc(who, func(i int) bool { return i >= 0 && d.Clients[i].Est }) {
				delete(d.Lost, k)
				break
			}
		}
		if len(d.Lost) >= maxRoutes {
			return
		}
	}
	if len(l) < maxAskers {
		d.Lost[at] = append(l, ci)
		return
	}
	if i := slices.IndexFunc(l, func(i int) bool { return i >= 0 && !d.Clients[i].Est }); i >= 0 && d.Clients[ci].Est {
		l[i] = ci
	} else if l[len(l)-1] != others {
		d.Lost[at] = append(l, others)
	}
}

// room decides whether another mismatch is worth noting. Nobody gets to fill
// the list alone, and strangers leave half of it to established clients.
func (d *digest) room(n int, client func(int) int, ci int) bool {
	me := &d.Clients[ci]
	mine, near, strangers := 0, 0, 0
	for i := range n {
		o := &d.Clients[client(i)]
		if client(i) == ci {
			mine++
		}
		if o.Net == me.Net {
			near++
		}
		if !o.Est {
			strangers++
		}
	}
	return mine < missEach && near < missPerNet && n < 2*maxMisses && (me.Est || strangers < maxMisses)
}

// dropField makes room by dropping a field only one stranger has sent.
func (d *digest) dropField(r *route) bool {
	for name, who := range r.Fields {
		if len(who) != 1 {
			continue
		}
		for ci := range who {
			if c := d.Clients[ci]; !c.Est && !c.Trusted {
				delete(r.Fields, name)
				delete(r.Count, name)
				return true
			}
		}
	}
	return false
}

// makeRoom drops routes that only a single stranger has visited, so inventing
// addresses can't crowd out real pages.
func (d *digest) makeRoom() bool {
	n := 0
	for name, r := range d.Routes {
		if len(r.Clients) > 1 || len(r.Misses) > 0 {
			continue
		}
		for ci := range r.Clients {
			if c := d.Clients[ci]; !c.Est && !c.Trusted {
				delete(d.Routes, name)
				n++
			}
		}
		if n >= maxRoutes/4 {
			break
		}
	}
	return n > 0
}

// Store keeps the digests on disk.
type Store struct {
	dir      string
	done     map[string][]time.Time // segments, with the periods they reach into
	has      map[time.Time]map[string]bool
	open     map[time.Time]*digest // the ones being added to
	collapse []string
	never    map[string]bool
}

var reDigest = regexp.MustCompile(`^(\d{8}T\d{2})\.zst$`)

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, done: map[string][]time.Time{}, has: map[time.Time]map[string]bool{}, open: map[time.Time]*digest{}}
	for _, at := range s.periods() {
		var h digestHead
		if err := s.read(at, 1, &h); err != nil {
			// Damaged. Its events will be read again as far as they still exist.
			os.Remove(s.path(at))
			continue
		}
		s.note(&h)
	}
	return s, nil
}

// Collapse sets the paths whose names are taken as data from the start, and
// those where that must not happen.
func (s *Store) Collapse(paths []string, never map[string]bool) {
	s.collapse, s.never = nil, never
	for _, c := range paths {
		if !slices.Contains(s.collapse, c) && !never[c] {
			s.collapse = append(s.collapse, c)
		}
	}
	slices.Sort(s.collapse)
}

func (s *Store) note(h *digestHead) {
	has := map[string]bool{}
	for seg, periods := range h.Done {
		has[seg] = true
		s.done[seg] = periods
	}
	s.has[h.Start] = has
}

func (s *Store) path(at time.Time) string {
	return filepath.Join(s.dir, at.UTC().Format(digestName)+".zst")
}

func (s *Store) periods() (out []time.Time) {
	list, _ := os.ReadDir(s.dir)
	for _, e := range list {
		if m := reDigest.FindStringSubmatch(e.Name()); m != nil {
			if t, err := time.Parse(digestName, m[1]); err == nil {
				out = append(out, t)
			}
		}
	}
	return out
}

// A digest file holds its head, its clients, its routes, the lost and the items on lines, so
// the first parts can be read without the rest.
func (s *Store) read(at time.Time, lines int, into ...any) error {
	f, err := os.Open(s.path(at))
	if err != nil {
		return err
	}
	defer f.Close()
	z, err := zstd.NewReader(f, zstd.WithDecoderConcurrency(1))
	if err != nil {
		return err
	}
	defer z.Close()
	in := bufio.NewReaderSize(z, 1<<16)
	for i := range lines {
		line, err := in.ReadBytes('\n')
		if err == io.EOF && i >= 3 {
			return nil // written before there were more lines
		}
		if err != nil {
			return errors.Join(io.ErrUnexpectedEOF, err)
		}
		if err := json.Unmarshal(line, into[i]); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) load(at time.Time) *digest {
	if d := s.open[at]; d != nil {
		return d
	}
	d := newDigest(at)
	d.Askers, d.Signs = 0, 0 // unless the file says so
	if err := s.read(at, 5, &d.digestHead, &d.Clients, &d.Routes, &d.Lost, &d.Items); err != nil {
		d = newDigest(at)
	}
	for i, c := range d.Clients {
		d.byKey[c.Key] = i
	}
	s.open[at] = d
	return d
}

func (s *Store) save(d *digest) error {
	tmp := s.path(d.Start) + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	z, _ := zstd.NewWriter(f, zstd.WithEncoderConcurrency(1))
	enc := json.NewEncoder(z)
	err = errors.Join(enc.Encode(d.digestHead), enc.Encode(d.Clients), enc.Encode(d.Routes), enc.Encode(d.Lost), enc.Encode(d.Items), z.Close(), f.Close())
	if err == nil {
		err = os.Rename(tmp, s.path(d.Start))
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	s.note(&d.digestHead)
	return nil
}

func (s *Store) counted(seg string) bool {
	periods, ok := s.done[seg]
	for _, p := range periods {
		ok = ok && s.has[p][seg]
	}
	return ok
}

// Ingest adds every finished event file that isn't counted yet. It can stop at
// any point and be run again without counting anything twice.
func (s *Store) Ingest(eventsDir string) (int, error) {
	list, err := events.Finished(eventsDir)
	if err != nil {
		return 0, err
	}
	n := 0
	names := policy.NewCollapser(s.collapse)
	dirty := map[time.Time]bool{}
	flush := func() error {
		for at := range dirty {
			if err := s.save(s.open[at]); err != nil {
				return err
			}
			delete(dirty, at)
		}
		// Only the newest digests are likely to be needed again.
		for len(s.open) > 3 {
			delete(s.open, slices.MinFunc(slices.Collect(maps.Keys(s.open)), time.Time.Compare))
		}
		return nil
	}
	for _, seg := range list {
		if s.counted(seg) {
			continue
		}
		touched := map[time.Time]*digest{}
		err := events.Read(filepath.Join(eventsDir, seg), func(e *events.Event) bool {
			at := e.T.UTC().Truncate(Period)
			d := touched[at]
			if d == nil {
				d = s.load(at)
				touched[at] = d
			}
			if _, already := d.Done[seg]; !already {
				d.add(e, names.Apply(e.Route))
			}
			return true
		})
		if errors.Is(err, os.ErrNotExist) {
			continue // removed to save space
		}
		if err != nil {
			return n, err
		}
		if len(touched) == 0 {
			at := events.SegmentStart(seg).UTC().Truncate(Period)
			touched[at] = s.load(at)
		}
		periods := slices.SortedFunc(maps.Keys(touched), time.Time.Compare)
		for at, d := range touched {
			d.Done[seg] = periods
			dirty[at] = true
		}
		s.done[seg] = periods
		if n++; n%20 == 0 {
			if err := flush(); err != nil {
				return n, err
			}
		}
	}
	return n, flush()
}

// Purge removes digests past their use.
func (s *Store) Purge(now time.Time) {
	for _, at := range s.periods() {
		if now.Sub(at) > keep+Period {
			os.Remove(s.path(at))
			for seg := range s.has[at] {
				delete(s.done, seg)
			}
			delete(s.has, at)
		}
	}
}
