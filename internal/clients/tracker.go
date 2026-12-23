package clients

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	halfLife       = 30 * time.Minute
	shortBlock     = 10 * time.Minute
	longBlock      = time.Hour
	maxLongBlock   = 7 * 24 * time.Hour
	repeatWindow   = 24 * time.Hour      // a second short block within this is a long one
	memory         = 30 * 24 * time.Hour // how long flags and repeats are remembered
	establishedAge = 24 * time.Hour
	establishedOK  = 20
	ratePerMinute  = 60
	evictionSample = 64
	idleStranger   = 3 * 24 * time.Hour // how long someone not yet established is remembered
	newPerHour     = 100                // identities one address may add in an hour
	saveBatch      = 500
)

// thresholds[n] is the suspicion at which stage n starts.
var thresholds = [6]float64{0, 5, 15, 30, 60, 120}

// afterBlock is the suspicion a client comes back with: stage 2.
const afterBlock = 20

// afterMistake is stage 1: worth watching, but nothing changes for them.
const afterMistake = 10

// Evidence is one reason to suspect a client.
type Evidence struct {
	Kind   string
	Points float64
	Stage  int // go straight to this stage
	Cap    int // these points can't take a client past this stage

	Mistake bool // the first time may be one, even for a newcomer
}

type Decision struct {
	Stage       int
	Established bool
	Longtime    bool      // the same, but for what they have done wrong lately
	Until       time.Time // when a block ends
	Reasons     []string  // latest evidence, oldest first
}

type state struct {
	Addr      string    `json:"addr,omitempty"`
	Score     float64   `json:"score,omitempty"`
	At        time.Time `json:"at"` // when Score was right
	First     time.Time `json:"first"`
	Seen      time.Time `json:"seen"`
	OK        int       `json:"ok,omitempty"`
	Until     time.Time `json:"until,omitzero"`
	Block     int       `json:"block,omitempty"`
	ShortAt   time.Time `json:"short_at,omitzero"`
	Long      int       `json:"long,omitempty"`
	LongAt    time.Time `json:"long_at,omitzero"`
	FlagAt    time.Time `json:"flag_at,omitzero"`
	Mistake   string    `json:"mistake,omitempty"`
	MistakeAt time.Time `json:"mistake_at,omitzero"`
	Reasons   []string  `json:"reasons,omitempty"`

	// For an address:
	Added   int       `json:"added,omitempty"` // identities added since AddedAt
	AddedAt time.Time `json:"added_at,omitzero"`
	Last    string    `json:"last,omitempty"` // an identity charged here without a record of its own

	tokens  float64
	tokenAt time.Time
}

func (s *state) score(now time.Time) float64 {
	d := now.Sub(s.At)
	if d <= 0 {
		return s.Score
	}
	return s.Score * math.Exp2(-float64(d)/float64(halfLife))
}

func (s *state) blocked(now time.Time) bool { return s.Until.After(now) }

func (s *state) stage(now time.Time) int {
	if s.blocked(now) {
		return s.Block
	}
	return min(stageOf(s.score(now)), 3)
}

func stageOf(score float64) int {
	n := 0
	for i, t := range thresholds {
		if score >= t {
			n = i
		}
	}
	return n
}

func (s *state) established(now time.Time) bool {
	flagged := !s.FlagAt.IsZero() && now.Sub(s.FlagAt) < memory
	return !flagged && s.longtime(now)
}

func (s *state) longtime(now time.Time) bool {
	return s.OK >= establishedOK && now.Sub(s.First) >= establishedAge
}

func (s *state) block(stage int, now time.Time) {
	if stage == 4 && !s.ShortAt.IsZero() && now.Sub(s.ShortAt) < repeatWindow {
		stage = 5
	}
	d := shortBlock
	if stage >= 5 {
		stage = 5
		if now.Sub(s.LongAt) > memory {
			s.Long = 0
		}
		d = maxLongBlock
		if s.Long < 8 {
			d = min(longBlock<<s.Long, maxLongBlock)
		}
		s.Long++
	} else {
		s.ShortAt = now
	}
	until := now.Add(d)
	if s.Until.After(until) {
		until, stage = s.Until, max(stage, s.Block)
	}
	s.Until, s.Block = until, stage
	if stage == 5 {
		s.LongAt = until
	}
	s.Score, s.At = afterBlock, until
}

// expired reports whether a record no longer says anything useful.
func (s *state) expired(now time.Time) bool {
	idle := now.Sub(s.Seen)
	if s.blocked(now) || idle <= idleStranger {
		return false
	}
	flagged := !s.FlagAt.IsZero() && now.Sub(s.FlagAt) < memory
	return idle > memory || (!flagged && !s.established(now))
}

// charge applies evidence. It returns true if the client was let off.
func (s *state) charge(ev Evidence, now time.Time) (forgiven bool) {
	if len(s.Reasons) == 0 || s.Reasons[len(s.Reasons)-1] != ev.Kind {
		s.Reasons = append(s.Reasons, ev.Kind)
		if len(s.Reasons) > 5 {
			s.Reasons = s.Reasons[len(s.Reasons)-5:]
		}
	}
	if ev.Stage >= 4 {
		// Anyone can be tricked into opening one bad link.
		if ev.Stage == 4 && (ev.Mistake || s.established(now)) &&
			(s.Mistake == "" || s.Mistake == ev.Kind || now.Sub(s.MistakeAt) > memory) {
			s.Mistake, s.MistakeAt = ev.Kind, now
			if s.score(now) < afterMistake {
				s.Score, s.At = afterMistake, now
			}
			return true
		}
		s.FlagAt = now
		s.block(ev.Stage, now)
		return false
	}
	old := s.score(now)
	next := max(old+ev.Points, thresholds[ev.Stage])
	if ev.Cap > 0 {
		next = max(old, min(next, thresholds[ev.Cap+1]-1))
	}
	if n := stageOf(next); n >= 4 {
		s.FlagAt = now
		s.block(n, now)
		return false
	} else if n >= 2 {
		s.FlagAt = now
	}
	if s.At.After(now) { // blocked: keep the score for when the block ends
		s.Score = next
		return false
	}
	s.Score, s.At = next, now
	return false
}

// Tracker remembers clients in memory.
type Tracker struct {
	mu     sync.Mutex
	max    int
	m      map[string]*state
	saving sync.Mutex
}

func NewTracker(max int) *Tracker { return &Tracker{max: max, m: map[string]*state{}} }

func (t *Tracker) get(key string, now time.Time) *state {
	s := t.m[key]
	if s == nil {
		if len(t.m) >= t.max {
			t.evict(now)
		}
		s = &state{First: now, At: now, tokens: ratePerMinute, tokenAt: now}
		t.m[key] = s
	}
	if now.After(s.Seen) {
		s.Seen = now
	}
	return s
}

// evict drops the client that matters least out of a random sample.
func (t *Tracker) evict(now time.Time) {
	rank := func(s *state) int {
		switch {
		case s.blocked(now):
			return 2
		case s.established(now):
			return 1
		}
		return 0
	}
	var victim string
	var best *state
	n := 0
	for k, s := range t.m {
		if best == nil || rank(s) < rank(best) || (rank(s) == rank(best) && s.Seen.Before(best.Seen)) {
			victim, best = k, s
		}
		if n++; n >= evictionSample && rank(best) == 0 {
			break
		}
	}
	delete(t.m, victim)
}

// identity returns the record of a cookie or token, adding one unless its
// address has added too many lately. Without a record the client is simply
// treated as its address.
func (t *Tracker) identity(id Identity, now time.Time) *state {
	if t.m[id.Key] == nil {
		a := t.get(id.Addr, now)
		if now.Sub(a.AddedAt) >= time.Hour {
			a.Added, a.AddedAt = 0, now
		}
		if a.Added >= newPerHour {
			return nil
		}
		a.Added++
	}
	s := t.get(id.Key, now)
	s.Addr = id.Addr
	return s
}

// Charge records evidence against the client and its address. A token nobody
// has vouched for is not worth remembering, so only its address is charged.
// When an established client is let off, its neighbours are too.
func (t *Tracker) Charge(id Identity, ev Evidence, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if id.Key != id.Addr {
		var s *state
		if id.Kind == "cookie" || t.m[id.Key] != nil {
			s = t.identity(id, now)
		}
		if s == nil {
			t.get(id.Addr, now).Last = id.Key
		} else if s.charge(ev, now) {
			return
		}
	}
	t.get(id.Addr, now).charge(ev, now)
}

// ChargeSelf records evidence against a client alone, and not against others at
// the same address. If there is no room to remember the client, the address is
// watched, and no more than that.
func (t *Tracker) ChargeSelf(id Identity, ev Evidence, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s := t.identity(id, now); s != nil {
		s.charge(ev, now)
		return
	}
	ev.Cap = 1
	t.get(id.Addr, now).charge(ev, now)
}

// ChargeAddr records evidence against an address, whoever is using it now.
func (t *Tracker) ChargeAddr(addr string, ev Evidence, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.get(addr, now).charge(ev, now)
}

// Success records that the app accepted a request.
func (t *Tracker) Success(id Identity, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if id.Key != id.Addr {
		if s := t.identity(id, now); s != nil {
			s.OK++
		}
	}
	t.get(id.Addr, now).OK++
}

// Decide says how to treat a client. Until a client is established it shares
// the stage of its address, so inventing identities gains nothing.
func (t *Tracker) Decide(id Identity, now time.Time) Decision {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.decide(id, now)
}

func (t *Tracker) decide(id Identity, now time.Time) Decision {
	var d Decision
	own := t.m[id.Key]
	if own != nil {
		d = Decision{Stage: own.stage(now), Established: own.established(now), Longtime: own.longtime(now), Until: own.Until, Reasons: own.Reasons}
	}
	if addr := t.m[id.Addr]; addr != nil && !d.Established && id.Kind == "token" && addr.established(now) {
		// Programs often use a new token every hour, so their address speaks for
		// them. Their own record still counts against them.
		d = Decision{Stage: max(d.Stage, addr.stage(now)), Established: true, Until: addr.Until, Reasons: addr.Reasons}
	} else if addr != nil && !d.Established {
		if s := addr.stage(now); s > d.Stage || (s == d.Stage && addr.Until.After(d.Until)) {
			d.Stage, d.Until, d.Reasons = s, addr.Until, addr.Reasons
		}
	}
	if d.Stage < 4 {
		d.Until = time.Time{}
	}
	d.Reasons = slices.Clone(d.Reasons)
	return d
}

// Allow spends one request from the client's allowance of 60 a minute.
func (t *Tracker) Allow(id Identity, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := id.Addr
	if t.decide(id, now).Established {
		key = id.Key
	}
	s := t.get(key, now)
	if d := now.Sub(s.tokenAt); d > 0 {
		s.tokens = min(ratePerMinute, s.tokens+d.Seconds()*ratePerMinute/60)
		s.tokenAt = now
	}
	if s.tokens < 1 {
		return false
	}
	s.tokens--
	return true
}

// Pardon ends every block and suspicion. What visitors have done well stays, and
// so does being caught by bait, which can't be a misjudgement.
func (t *Tracker) Pardon() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, s := range t.m {
		if !slices.ContainsFunc(s.Reasons, func(r string) bool { return strings.HasPrefix(r, "decoy") }) {
			s.FlagAt = time.Time{}
		}
		s.Score, s.Until, s.Block, s.ShortAt, s.Long, s.LongAt, s.Reasons = 0, time.Time{}, 0, time.Time{}, 0, time.Time{}, nil
	}
}

// Unblock clears a client's record, that of its address, and those of everyone
// else using that address, so nobody stays blocked by association.
func (t *Tracker) Unblock(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	addr := ""
	if s := t.m[key]; s != nil {
		addr = s.Addr
		if addr == "" {
			addr = key
		}
	} else {
		for k, s := range t.m {
			if s.Last == key {
				addr = k
			}
		}
	}
	if addr == "" {
		return false
	}
	for k, x := range t.m {
		if k == addr || x.Addr == addr {
			*x = state{Addr: x.Addr, First: x.First, Seen: x.Seen, OK: x.OK, At: x.Seen, Added: x.Added, AddedAt: x.AddedAt,
				tokens: ratePerMinute, tokenAt: x.Seen}
		}
	}
	return true
}

func (t *Tracker) Len() int { t.mu.Lock(); defer t.mu.Unlock(); return len(t.m) }

// ClientInfo describes a client for people.
type ClientInfo struct {
	Key         string    `json:"key"`
	Kind        string    `json:"kind"`
	Stage       int       `json:"stage"`
	Established bool      `json:"established"`
	Until       time.Time `json:"until,omitzero"`
	Reasons     []string  `json:"reasons,omitempty"`
}

var kinds = map[string]string{"c_": "cookie", "t_": "token", "a_": "address"}

// Snapshot lists clients, most suspect first.
func (t *Tracker) Snapshot(now time.Time) []ClientInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	return describe(t.m, now)
}

func describe(m map[string]*state, now time.Time) []ClientInfo {
	out := make([]ClientInfo, 0, len(m))
	for k, s := range m {
		c := ClientInfo{Key: k, Stage: s.stage(now), Established: s.established(now), Reasons: s.Reasons}
		if len(k) > 2 {
			c.Kind = kinds[k[:2]]
		}
		if s.blocked(now) {
			c.Until = s.Until
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Stage != out[j].Stage {
			return out[i].Stage > out[j].Stage
		}
		return strings.Compare(out[i].Key, out[j].Key) < 0
	})
	return out
}

// Save writes all clients to path and forgets those not worth keeping. The
// file holds keyed hashes, not addresses. Requests only ever wait for a small
// batch to be copied.
func (t *Tracker) Save(path string, now time.Time) (err error) {
	t.saving.Lock()
	defer t.saving.Unlock()
	t.mu.Lock()
	keys := slices.Collect(maps.Keys(t.m))
	t.mu.Unlock()

	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.Remove(tmp)
		}
	}()
	out := bufio.NewWriter(f)
	type entry struct {
		key string
		s   state
	}
	batch, sep := make([]entry, 0, saveBatch), "{"
	for chunk := range slices.Chunk(keys, saveBatch) {
		batch = batch[:0]
		t.mu.Lock()
		for _, k := range chunk {
			if s := t.m[k]; s == nil {
				continue
			} else if s.expired(now) {
				delete(t.m, k)
			} else {
				batch = append(batch, entry{k, *s})
			}
		}
		t.mu.Unlock()
		for i := range batch {
			b, err := json.Marshal(&batch[i].s)
			if err != nil {
				return errors.Join(err, f.Close())
			}
			fmt.Fprintf(out, "%s%q:%s", sep, batch[i].key, b)
			sep = ",\n"
		}
	}
	if sep == "{" {
		out.WriteString("{")
	}
	out.WriteString("}\n")
	if err := errors.Join(out.Flush(), f.Close()); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Load restores clients saved earlier. A missing file is a first run.
func (t *Tracker) Load(path string) error {
	m, err := read(path)
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, s := range m {
		if s != nil && len(t.m) < t.max {
			s.tokens = ratePerMinute
			t.m[k] = s
		}
	}
	return nil
}

func read(path string) (map[string]*state, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m map[string]*state
	return m, json.Unmarshal(b, &m)
}

// ReadSnapshot describes the clients in a file written by Save.
func ReadSnapshot(path string, now time.Time) ([]ClientInfo, error) {
	m, err := read(path)
	return describe(m, now), err
}
