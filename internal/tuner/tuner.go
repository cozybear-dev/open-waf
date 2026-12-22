package tuner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"openwaf/internal/config"
	"openwaf/internal/control"
	"openwaf/internal/learn"
	"openwaf/internal/policy"
	"openwaf/internal/proxy"
)

const (
	stepEvery   = time.Hour
	lookEvery   = 5 * time.Minute // for rules the proxy has paused
	keepHistory = 300
	keepLog     = 500
	handsOff    = 14 * day // after a rollback
)

type Tuner struct {
	cfg   *config.Config
	now   func() time.Time
	store *learn.Store

	stepping sync.Mutex // held during a whole step; guards store

	mu      sync.Mutex // held only for short; guards the rest
	st      *state
	policy  *policy.Policy // as last published
	base    *policy.Policy // the operator's own settings in it
	changes []Change       // since then
}

func New(cfg *config.Config, now func() time.Time) (*Tuner, error) {
	t := &Tuner{cfg: cfg, now: now}
	for _, d := range []string{"tuner", "policy/history", "control-tuner"} {
		if err := os.MkdirAll(filepath.Join(cfg.DataDir, d), 0o700); err != nil {
			return nil, err
		}
	}
	var err error
	if t.store, err = learn.Open(filepath.Join(cfg.DataDir, "learn")); err != nil {
		return nil, err
	}
	s := policy.NewStore(t.policyPath())
	if err := s.Reload(); err != nil {
		return nil, fmt.Errorf("the policy file has to be fixed first: %w", err)
	}
	t.policy = s.Current()
	st, found, err := loadState(t.statePath())
	if err != nil {
		slog.Error("the tuner's memory is unreadable, going by the policy; the damaged file is kept", "error", err)
		os.Rename(t.statePath(), t.statePath()+".damaged")
	}
	t.st = st
	if !found {
		t.adopt(t.policy)
	}
	if err := t.st.obey(t.operatorPath()); err != nil {
		// Better to change nothing than to undo what the operator decided.
		slog.Error("your pins and freeze are unreadable, so nothing will change until you run openwaf unfreeze", "error", err)
		t.st.Frozen = true
	}
	// Whoever has taken something out of the policy file by hand meant it.
	t.st.Exclusions = slices.DeleteFunc(t.st.Exclusions, func(e policy.Exclusion) bool { return !slices.Contains(t.policy.Exclusions, e) })
	t.st.Bait = slices.DeleteFunc(t.st.Bait, func(d string) bool { return !slices.Contains(t.policy.Decoys, d) })
	t.st.NoBait = slices.DeleteFunc(t.st.NoBait, func(d string) bool { return slices.Contains(t.policy.Decoys, d) })
	t.st.NoTraps = slices.DeleteFunc(t.st.NoTraps, func(d string) bool { return !slices.Contains(t.policy.NoTraps, d) })
	t.st.Temporary = slices.DeleteFunc(t.st.Temporary, func(x Temporary) bool { return !hasPattern(t.policy, x.ID) })
	if found {
		t.editedLimits()
	} else {
		t.takeLimits(t.policy)
	}
	t.base = t.own(t.policy)
	// After a crash between writing the policy and writing the state.
	published := t.policy.Rules()
	for k, l := range t.st.Rules {
		if r, ok := published[k]; ok && l.Born == 0 && r.Rev == l.Rule.Rev {
			l.Born = t.policy.Version
		}
	}
	return t, nil
}

func (t *Tuner) operatorPath() string { return filepath.Join(t.cfg.DataDir, "tuner", "operator.json") }
func (t *Tuner) statePath() string    { return filepath.Join(t.cfg.DataDir, "tuner", "state.json") }
func (t *Tuner) policyPath() string   { return filepath.Join(t.cfg.DataDir, "policy", "current.json") }
func (t *Tuner) eventsDir() string    { return filepath.Join(t.cfg.DataDir, "events") }
func (t *Tuner) historyPath(v int) string {
	return filepath.Join(t.cfg.DataDir, "policy", "history", strconv.Itoa(v)+".json")
}

func (t *Tuner) warn(msg string, err error) { slog.Warn(msg, "error", err) }

// adopt takes over the rules of a policy, for when there is nothing else to
// go by.
func (t *Tuner) adopt(p *policy.Policy) {
	t.st.Collapse = slices.Clone(p.Collapse)
	for key, r := range p.Rules() {
		r.Next = nil
		t.st.Rules[key] = &Life{Rule: r, Since: t.now(), Born: p.Version, BlockAt: t.now()}
	}
	for name, r := range p.Routes {
		t.st.Known[name], t.st.Flags[name] = slices.Clone(r.Known), slices.Clone(r.Flags)
	}
}

func hasPattern(p *policy.Policy, id string) bool {
	return slices.ContainsFunc(p.Temporary, func(x policy.Pattern) bool { return x.ID == id })
}

// own returns the settings that didn't come from proposals.
func (t *Tuner) own(p *policy.Policy) *policy.Policy {
	b := &policy.Policy{DecoyCookie: p.DecoyCookie}
	for _, d := range p.Decoys {
		if !slices.Contains(t.st.Bait, d) {
			b.Decoys = append(b.Decoys, d)
		}
	}
	for _, d := range t.st.NoBait {
		if !slices.Contains(b.Decoys, d) {
			b.Decoys = append(b.Decoys, d)
		}
	}
	for _, d := range p.NoTraps {
		if !slices.Contains(t.st.NoTraps, d) {
			b.NoTraps = append(b.NoTraps, d)
		}
	}
	for _, e := range p.Exclusions {
		if !slices.Contains(t.st.Exclusions, e) {
			b.Exclusions = append(b.Exclusions, e)
		}
	}
	return b
}

// bait lists the bait paths with the requested changes.
func (t *Tuner) bait() (out []string) {
	for _, d := range append(slices.Clone(t.base.Decoys), t.st.Bait...) {
		if !slices.Contains(t.st.NoBait, d) && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out
}

// build writes the rules out as a policy. The operator's own bait and
// exclusions stay as they are.
func (t *Tuner) build() *policy.Policy {
	p := &policy.Policy{Version: t.policy.Version, Decoys: t.bait(), DecoyCookie: t.base.DecoyCookie, NoTraps: append(slices.Clone(t.base.NoTraps), t.st.NoTraps...), Exclusions: append(slices.Clone(t.base.Exclusions), t.st.Exclusions...),
		Routes: map[string]*policy.Route{}, Collapse: t.st.Collapse}
	for _, x := range t.st.Temporary {
		p.Temporary = append(p.Temporary, x.Pattern)
	}
	p.Items = t.limits()
	at := func(name string) *policy.Route {
		r := p.Routes[name]
		if r == nil {
			r = &policy.Route{Fields: map[string]*policy.Rule{}, Flags: t.st.Flags[name]}
			p.Routes[name] = r
		}
		return r
	}
	for key, l := range t.st.Rules {
		if l.Rule.Mode == policy.Learn {
			continue
		}
		name, field := split(key)
		rule := l.Rule
		rule.Alone = t.now().Before(l.Alone)
		if l.Next != nil {
			next := l.Next.Rule
			rule.Next = &next
		}
		switch r := at(name); field {
		case "params":
			r.Params = &rule
		case "path":
			r.Path = &rule
		default:
			r.Fields[field] = &rule
		}
	}
	for key, o := range t.st.Open {
		name, field := split(key)
		if r := p.Routes[name]; r != nil && t.st.Rules[key] == nil && !t.now().Before(o.Alone) {
			if r.Open == nil {
				r.Open = map[string]policy.Groups{}
			}
			r.Open[field] = o.Seen
		}
	}
	for name, known := range t.st.Known {
		r := p.Routes[name]
		if r == nil {
			continue
		}
		for _, f := range known {
			if r.Fields[f] == nil {
				r.Known = append(r.Known, f)
			}
		}
	}
	return p
}

// publish puts the rules in force if anything about them has changed.
func (t *Tuner) publish() error {
	next := t.build()
	a, _ := json.Marshal(next)
	b, _ := json.Marshal(t.policy)
	version := t.policy.Version
	if string(a) != string(b) {
		version++
		next.Version = version
		if err := next.Valid(); err != nil {
			return fmt.Errorf("refusing to publish a broken policy: %w", err)
		}
		// History first, so there is always something to go back to.
		if err := errors.Join(writeJSON(t.historyPath(version), next), writeJSON(t.policyPath(), next)); err != nil {
			return err
		}
		t.policy, t.st.Published = next, next.Items
		slog.Info("policy published", "version", version, "changes", len(t.changes))
		os.Remove(t.historyPath(version - keepHistory))
	}
	for _, l := range t.st.Rules {
		if l.Born == 0 {
			l.Born = version
		}
		if l.Next != nil && l.Next.Born == 0 {
			l.Next.Born = version
		}
	}
	for _, c := range t.changes {
		c.Version = version
		t.st.Log = append(t.st.Log, c)
	}
	t.changes = nil
	if n := len(t.st.Log); n > keepLog {
		t.st.Log = slices.Clone(t.st.Log[n-keepLog:])
	}
	return t.save()
}

func (t *Tuner) save() error {
	return errors.Join(writeJSON(t.operatorPath(), t.st.decided()), writeJSON(t.statePath(), t.st))
}

// Status is an overview for people.
type Status struct {
	Version  int
	Frozen   bool
	Step     time.Time
	Visitors int
	Need     int
	Refused  learn.Refusals // in the last week
	Caught   learn.Caught   // in the last month
	Items    map[string]policy.Items
	Rules    map[string]Life
	Held     []Held
	Log      []Change

	Proposals []Filed
	Looked    time.Time // when the analyst last did
	Temporary []Temporary
}

func (t *Tuner) Status() Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.st.status(t.policy)
}

func (s *state) status(p *policy.Policy) Status {
	out := Status{Version: p.Version, Items: p.Items, Frozen: s.Frozen, Step: s.Step, Visitors: s.Visitors, Need: s.Need, Refused: s.Refused, Caught: s.Caught, Rules: map[string]Life{}, Log: slices.Clone(s.Log),
		Proposals: slices.Clone(s.Proposals), Looked: s.Looked, Temporary: slices.Clone(s.Temporary)}
	for k, l := range s.Rules {
		out.Rules[k] = *l
	}
	for _, id := range sortedKeys(s.Held) {
		out.Held = append(out.Held, *s.Held[id])
	}
	return out
}

// ReadStatus reads the overview from disk, whether or not the tuner is running.
func ReadStatus(cfg *config.Config) (Status, error) {
	st, _, err := loadState(filepath.Join(cfg.DataDir, "tuner", "state.json"))
	if err != nil {
		return Status{}, err
	}
	if err := st.obey(filepath.Join(cfg.DataDir, "tuner", "operator.json")); err != nil {
		return Status{}, err
	}
	p := policy.NewStore(filepath.Join(cfg.DataDir, "policy", "current.json"))
	err = p.Reload()
	return st.status(p.Current()), err
}

// Accept applies a change that was waiting for the operator.
func (t *Tuner) Accept(id string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	h := t.st.Held[id]
	if h == nil {
		return fmt.Errorf("nothing is waiting under %q", id)
	}
	if l := t.st.Rules[h.Rule]; l != nil {
		if h.Opinion {
			t.trust(h.Rule, l)
			delete(t.st.Held, id) // it may be filed under the name of a page since merged
			t.note(h.Rule, "no longer asking the attack rules", "accepted by the operator")
			return t.publish()
		}
		if h.Next != nil {
			t.settle(h.Proposal, "in force", "accepted by the operator")
			was := l.Rule
			was.Next = nil
			t.replace(h.Rule, l, *h.Next, "accepted by the operator")
			l.Was = &Undoable{Rule: was, Proposal: h.Proposal, Accepted: true}
		} else if len(h.Values) > 0 {
			t.accept(h.Rule, l, h.Values, "accepted by the operator")
			t.trust(h.Rule, l) // or the attack rules might refuse it after all
		} else {
			t.goEasy(h.Rule, l, t.now(), ban, "as the operator asked")
		}
		l.Quiet = t.now()
	} else if o := t.st.Open[h.Rule]; o != nil {
		o.Alone = t.now().AddDate(10, 0, 0)
		t.note(h.Rule, "no longer asking the attack rules", "accepted by the operator")
	}
	delete(t.st.Held, id)
	return t.publish()
}

// trust does without the attack rules for a field, because the operator says so.
func (t *Tuner) trust(key string, l *Life) {
	l.Alone = t.now().AddDate(10, 0, 0)
	delete(t.st.Held, heldID(key+opinionQuestion))
}

// Dismiss drops a waiting change. It comes back if visitors keep sending it.
func (t *Tuner) Dismiss(id string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	h := t.st.Held[id]
	if h == nil {
		return fmt.Errorf("nothing is waiting under %q", id)
	}
	if l := t.st.Rules[h.Rule]; l != nil {
		l.Quiet = t.now()
	} else if o := t.st.Open[h.Rule]; o != nil {
		o.Quiet = t.now()
	}
	t.settle(h.Proposal, "refused", "dismissed by the operator")
	delete(t.st.Held, id)
	return t.save()
}

// Rollback puts the rules of an earlier version back in force. The tuner then
// leaves the affected rules alone for two weeks.
func (t *Tuner) Rollback(version int) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := policy.NewStore(t.historyPath(version))
	if _, err := os.Stat(t.historyPath(version)); err != nil {
		return fmt.Errorf("version %d is not in the history", version)
	}
	if err := s.Reload(); err != nil {
		return err
	}
	old := s.Current().Rules()
	until := t.now().Add(handsOff)
	for key, l := range t.st.Rules {
		r, had := old[key]
		if had && !r.Alone {
			l.Alone = time.Time{} // that goes back as well
		} else if had && r.Alone && !t.now().Before(l.Alone) {
			l.Alone = t.now().Add(lasts)
		}
		if had && same(r, l.Rule) && r.Mode == l.Rule.Mode {
			continue
		}
		if !had {
			r = l.Rule
			r.Mode = policy.Learn
		}
		r.Rev = l.Rule.Rev + 1
		r.Next = nil
		*l = Life{Rule: r, Since: t.now(), Hold: until, Pinned: l.Pinned, Tries: l.Tries, Alone: l.Alone}
	}
	for key, r := range old {
		if t.st.Rules[key] == nil {
			r.Rev++
			t.st.Rules[key] = &Life{Rule: r, Since: t.now(), Hold: until}
		}
	}
	for _, c := range t.st.Collapse {
		if !slices.Contains(s.Current().Collapse, c) {
			t.st.Apart[c] = until
		}
	}
	then := s.Current()
	t.st.Collapse = slices.Clone(then.Collapse)
	t.st.Merged = slices.DeleteFunc(t.st.Merged, func(c string) bool { return !slices.Contains(then.Collapse, c) })
	t.st.Exclusions = slices.DeleteFunc(t.st.Exclusions, func(e policy.Exclusion) bool { return !slices.Contains(then.Exclusions, e) })
	t.st.Bait = slices.DeleteFunc(t.st.Bait, func(d string) bool { return !slices.Contains(then.Decoys, d) })
	t.st.NoBait = slices.DeleteFunc(t.st.NoBait, func(d string) bool { return slices.Contains(then.Decoys, d) })
	t.st.NoTraps = slices.DeleteFunc(t.st.NoTraps, func(d string) bool { return !slices.Contains(then.NoTraps, d) })
	t.st.Temporary = slices.DeleteFunc(t.st.Temporary, func(x Temporary) bool { return !hasPattern(then, x.ID) })
	t.takeLimits(then)
	for i := range t.st.Proposals {
		// What was in force before that version stays so.
		if f := &t.st.Proposals[i]; f.Done.IsZero() || (f.Status == "in force" && !t.inForce(*f)) {
			t.settle(f.ID, "refused", "undone by the operator")
		}
	}
	t.note("", fmt.Sprintf("back to version %d", version), "by the operator")
	return t.publish()
}

// inForce reports whether a change the analyst brought about still stands.
func (t *Tuner) inForce(f Filed) bool {
	switch f.Kind {
	case "tighten":
		l := t.st.Rules[f.Rule]
		return l != nil && l.Was != nil && l.Was.Proposal == f.ID
	case "exclude":
		_, path, _ := strings.Cut(f.Page, " ")
		return slices.Contains(t.st.Exclusions, policy.Exclusion{Rule: f.AttackRule, Route: path})
	case "add_bait":
		return slices.Contains(t.st.Bait, f.Path)
	case "retire_bait":
		return slices.Contains(t.st.NoBait, f.Path) || slices.Contains(t.st.NoTraps, f.Path)
	case "merge":
		return slices.Contains(t.st.Merged, f.Path+"/*")
	case "temporary":
		return slices.ContainsFunc(t.st.Temporary, func(x Temporary) bool { return x.Proposal == f.ID })
	}
	return false
}

// Pin keeps a rule exactly as it is.
func (t *Tuner) Pin(key string, on bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	l := t.st.Rules[key]
	if l == nil {
		return fmt.Errorf("there is no rule %q", key)
	}
	l.Pinned = on
	t.note(key, map[bool]string{true: "pinned", false: "unpinned"}[on], "by the operator")
	return t.publish()
}

// Freeze stops all automatic changes, or allows them again.
func (t *Tuner) Freeze(on bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.st.Frozen = on
	t.note("", map[bool]string{true: "all changes stopped", false: "changes allowed again"}[on], "by the operator")
	return t.publish()
}

// ControlDir is where the command line leaves requests for the tuner.
func ControlDir(cfg *config.Config) string { return filepath.Join(cfg.DataDir, "control-tuner") }

var reNumber = regexp.MustCompile(`^\d{1,9}$`)

func (t *Tuner) command(req control.Request) control.Response {
	var err error
	switch req.Op {
	case "accept":
		err = t.Accept(req.Key)
	case "dismiss":
		err = t.Dismiss(req.Key)
	case "rollback":
		if !reNumber.MatchString(req.Key) {
			err = errors.New("give the number of a version")
			break
		}
		v, _ := strconv.Atoi(req.Key)
		err = t.Rollback(v)
	case "undo":
		err = t.Undo(req.Key)
	case "pin", "unpin":
		err = t.Pin(req.Key, req.Op == "pin")
	case "freeze", "unfreeze":
		err = t.Freeze(req.Op == "freeze")
	default:
		err = errors.New("unknown operation")
	}
	if err != nil {
		return control.Response{Error: err.Error()}
	}
	return control.Response{OK: true}
}

// Run keeps tuning until ctx ends. Steps run on the side, so that commands are
// answered at once however long a step takes.
func (t *Tuner) Run(ctx context.Context) {
	done := make(chan time.Duration, 1)
	step := func() {
		began := time.Now()
		if err := t.Step(); err != nil {
			slog.Error("tuning failed, will try again", "error", err)
		}
		done <- time.Since(began)
	}
	running, every, last, looked := true, stepEvery, time.Now(), time.Now()
	go step()
	paused := stamp(proxy.BreakerPath(t.cfg))
	tick := time.NewTicker(time.Second / 2)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			if running { // files are always written whole, so there is no harm in not waiting long
				select {
				case <-done:
				case <-time.After(5 * time.Second):
				}
			}
			return
		case took := <-done:
			// On a busy site a step can take minutes. Never spend more than a
			// twentieth of the time on it.
			running, last, every = false, time.Now(), max(stepEvery, 20*took)
		case <-tick.C:
		}
		control.Serve(ControlDir(t.cfg), t.command)
		if time.Since(looked) >= lookEvery {
			looked = time.Now()
			if s := stamp(proxy.BreakerPath(t.cfg)); s != paused {
				paused, last = s, time.Time{}
			}
		}
		if !running && time.Since(last) >= every {
			running = true
			go step()
		}
	}
}

func stamp(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return strings.Join([]string{fi.ModTime().String(), strconv.FormatInt(fi.Size(), 10)}, " ")
}
