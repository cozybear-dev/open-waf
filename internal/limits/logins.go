// Package limits counts what each single request doesn't show: that someone is
// trying out passwords, or going through everybody's records.
package limits

import (
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"slices"
	"sync"
	"time"
)

const (
	hour = time.Hour
	day  = 24 * time.Hour
	slot = 10 * time.Minute // sign-ins of a page are counted by this

	maxVisitors = 50_000
	maxAccounts = 50_000
	maxPages    = 200
	maxTries    = 32 // remembered per visitor
	maxUnderway = 10 // different ones a visitor can have under way at once

	manyAccounts = 5  // failing for so many different ones is not forgetfulness
	manyFailures = 10 // of one visitor for one account in an hour
	underAttack  = 20 // failures by strangers, for one account in an hour or on one page in ten minutes
	usedUp       = 2  // failures in a day after which a stranger no longer goes first
	peakDays     = 14
)

// Why a sign-in has to wait.
const (
	Again    = "signin:again"    // the same visitor failed for this account many times
	Account  = "signin:account"  // strangers keep failing for this account
	Crowded  = "signin:crowded"  // far more sign-ins fail on this page than normal
	Parallel = "signin:parallel" // too many at once from one visitor

	Stuffing = "signin:stuffing" // trying one account after another
)

// Try is one attempt to sign in.
type Try struct {
	Who     string // the visitor if it is a regular, and otherwise the address
	Addr    string
	Regular bool
	Account uint64 // 0 if the request doesn't say
	Secret  uint64 // account and password together, so that a repeat can be told from a guess
	Page    string
}

// Outcome is what the app made of it.
type Outcome int

const (
	Unknown Outcome = iota
	Worked
	Failed
)

type try struct {
	account, secret uint64
	at              int64 // seconds
	made            Outcome
}

type visitor struct {
	tries  []try // the oldest first, one for each secret
	seen   int64
	failed int // since the time below, for a day
	since  int64
}

type account struct {
	fails window
	goods window
	last  int64 // when a stranger was last let through
	good  int64 // when someone last signed in
	seen  int64
}

type page struct {
	fails, good, refused window
	regulars             window // failures of regulars
	first, others        bucket
	seen                 int64

	// The busiest ten minutes of each day, leaving out attacks.
	day    int64
	peak   int
	peaks  []int
	normal int
}

// Logins keeps count of sign-ins, in memory and as keyed numbers only.
type Logins struct {
	mu       sync.Mutex
	visitors map[string]*visitor
	accounts map[uint64]*account
	pages    map[string]*page
}

func NewLogins() *Logins {
	return &Logins{visitors: map[string]*visitor{}, accounts: map[uint64]*account{}, pages: map[string]*page{}}
}

// Ask says whether an attempt may go to the app: "" or the reason why it has to
// wait. Whoever gets "" has to call Done.
func (l *Logins) Ask(t Try, now time.Time) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	at := now.Unix()
	v, p := l.visitor(t.Who, at), l.page(t.Page, at)
	fails, underway, last, known, signedIn := 0, 0, int64(0), false, false
	for _, x := range v.tries {
		if x.secret == t.Secret {
			known = true
			if x.made == Worked {
				return ""
			}
		}
		if x.made == Unknown && at-x.at < 120 {
			underway++
		}
		if x.account != t.Account {
			continue
		}
		if x.made == Worked {
			signedIn = true
			continue
		}
		last = max(last, x.at)
		if x.made == Failed && at-x.at < seconds(hour) {
			fails++
		}
	}
	if fails >= manyFailures && at-last < 60 {
		return Again
	}
	if underway >= maxUnderway && !known {
		return Parallel
	}
	if !t.Regular && !signedIn {
		if a := l.accounts[t.Account]; t.Account != 0 && a != nil && a.attacked(now) {
			if at-a.last < 60 {
				return Account
			}
			a.last = at
		}
		if p.guarded(now) {
			// Those who haven't failed yet have a queue of their own, or an
			// attacker would keep all newcomers out. It is wide, so that the
			// attacker's addresses soon belong in the other one.
			perMinute, b := max(6, float64(p.normal)/5), &p.others
			if v.failed < usedUp {
				perMinute, b = max(30, 3*float64(p.normal)), &p.first
			}
			if !b.take(now, perMinute) {
				p.refused.add(now, slot)
				return Crowded
			}
		}
	}
	if !known {
		v.add(try{t.Account, t.Secret, at, Unknown})
	}
	return ""
}

// Done notes how an attempt ended. It returns true for someone who is trying
// out passwords for one account after another.
func (l *Logins) Done(t Try, how Outcome, now time.Time) (stuffing bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	at := now.Unix()
	v, p := l.visitor(t.Who, at), l.page(t.Page, at)
	i := slices.IndexFunc(v.tries, func(x try) bool { return x.secret == t.Secret })
	switch {
	case how == Unknown:
		if i >= 0 && v.tries[i].made == Unknown {
			v.tries = slices.Delete(v.tries, i, i+1)
		}
		return false
	case how == Worked:
		if !v.worked(t, at) {
			return false // Basic authentication does this with every request
		}
		if t.Who != t.Addr { // it speaks for the address too
			l.visitor(t.Addr, at).worked(t, at)
		}
		// An account counts once, or an attacker could make up for failures by
		// signing in to one of their own over and over.
		if t.Account != 0 {
			a := l.account(t.Account, at)
			a.goods.add(now, hour)
			if at-a.good <= seconds(slot) {
				return false
			}
			a.good = at
		}
		p.good.add(now, slot)
		p.note(now)
		return false
	case i >= 0 && v.tries[i].made == Failed: // the same again, such as by a program with an old password
		v.tries[i].at = at
		return false
	case i >= 0:
		v.tries[i].made, v.tries[i].at = Failed, at
	default:
		v.add(try{t.Account, t.Secret, at, Failed})
	}
	if t.Regular {
		p.regulars.add(now, slot)
	} else {
		if at-v.since > seconds(day) {
			v.failed, v.since = 0, at
		}
		v.failed++
		p.fails.add(now, slot)
		if t.Account != 0 {
			l.account(t.Account, at).fails.add(now, hour)
		}
	}
	p.note(now)
	return !p.broken(now) && v.stuffing(at)
}

// attacked reports whether strangers keep failing for an account. If many get in
// as well, it isn't an account but something every visitor sends.
func (a *account) attacked(now time.Time) bool {
	n := a.fails.count(now, hour)
	return n >= underAttack && n > 3*a.goods.count(now, hour)
}

func (v *visitor) stuffing(at int64) bool {
	bad, good, fails := map[uint64]bool{}, 0, 0
	for _, x := range v.tries {
		switch {
		case x.account == 0 || at-x.at >= seconds(hour):
		case x.made == Failed:
			bad[x.account] = true
			fails++
		case x.made == Worked:
			good++
		}
	}
	return len(bad) >= manyAccounts && fails > 3*good
}

func (v *visitor) add(x try) {
	if len(v.tries) >= maxTries {
		v.tries = slices.Delete(v.tries, 0, 1)
	}
	v.tries = append(v.tries, x)
}

// worked notes that an account was signed in to, and forgives what went before.
// It returns false if that was so a moment ago as well.
func (v *visitor) worked(t Try, at int64) bool {
	for i := range v.tries {
		if x := &v.tries[i]; x.secret == t.Secret && x.made == Worked {
			recent := at-x.at <= seconds(slot)
			x.at = at
			return !recent
		}
	}
	v.tries = slices.DeleteFunc(v.tries, func(x try) bool {
		if x.account == t.Account && x.made == Failed {
			v.failed = max(0, v.failed-1)
		}
		return x.account == t.Account
	})
	v.add(try{t.Account, t.Secret, at, Worked})
	return true
}

// broken reports whether nobody can sign in, regulars included. Then the app is
// to blame, and nobody else.
func (p *page) broken(now time.Time) bool {
	return p.regulars.count(now, slot) >= 3 && p.good.count(now, slot) == 0
}

// guarded reports whether far more sign-ins fail than normal. Refused ones
// count, so it lasts as long as the attack.
func (p *page) guarded(now time.Time) bool {
	bad := p.fails.count(now, slot) + p.refused.count(now, slot)
	return !p.broken(now) && bad > max(underAttack, 3*float64(p.normal)) && bad > 2*p.good.count(now, slot)
}

// note keeps the busiest ten minutes of the day, and what is normal: the median
// of those over two weeks.
func (p *page) note(now time.Time) {
	if d := now.Unix() / seconds(day); d != p.day {
		if p.day != 0 {
			p.peaks = append(p.peaks, p.peak)
			p.peaks = p.peaks[max(0, len(p.peaks)-peakDays):]
			p.settle()
		}
		p.day, p.peak = d, 0
	}
	if !p.guarded(now) {
		p.peak = max(p.peak, int(p.fails.count(now, slot)+p.good.count(now, slot)))
	}
}

func (p *page) settle() {
	if len(p.peaks) < 3 {
		p.normal = 0
		return
	}
	s := slices.Sorted(slices.Values(p.peaks))
	p.normal = s[(len(s)-1)/2]
}

func seconds(d time.Duration) int64 { return int64(d / time.Second) }

func (l *Logins) visitor(who string, at int64) *visitor {
	v := l.visitors[who]
	if v == nil {
		if len(l.visitors) >= maxVisitors {
			evict(l.visitors, func(v *visitor) int64 { return v.seen })
		}
		v = &visitor{}
		l.visitors[who] = v
	}
	v.seen = at
	v.tries = slices.DeleteFunc(v.tries, func(x try) bool { return at-x.at > seconds(day) })
	return v
}

func (l *Logins) account(name uint64, at int64) *account {
	a := l.accounts[name]
	if a == nil {
		if len(l.accounts) >= maxAccounts {
			evict(l.accounts, func(a *account) int64 { return a.seen + 600*int64(a.fails.cur+a.fails.prev) })
		}
		a = &account{}
		l.accounts[name] = a
	}
	a.seen = at
	return a
}

func (l *Logins) page(name string, at int64) *page {
	p := l.pages[name]
	if p == nil {
		if len(l.pages) >= maxPages {
			evict(l.pages, func(p *page) int64 { return p.seen + int64(len(p.peaks))*seconds(day) })
		}
		p = &page{}
		l.pages[name] = p
	}
	p.seen = at
	return p
}

// evict drops what matters least out of a random few.
func evict[K comparable, V any](m map[K]V, worth func(V) int64) {
	var victim K
	least, n := int64(0), 0
	for k, v := range m {
		if w := worth(v); n == 0 || w < least {
			victim, least = k, w
		}
		if n++; n >= 16 {
			break
		}
	}
	delete(m, victim)
}

// Save writes down what is normal. The rest is forgotten in a restart.
func (l *Logins) Save(path string) error {
	l.mu.Lock()
	keep := map[string][]int{}
	for name, p := range l.pages {
		if len(p.peaks) > 0 {
			keep[name] = slices.Clone(p.peaks)
		}
	}
	l.mu.Unlock()
	old, _ := load(path)
	if maps.EqualFunc(keep, old, slices.Equal) {
		return nil
	}
	b, _ := json.Marshal(keep)
	if err := os.WriteFile(path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func (l *Logins) Load(path string) error {
	m, err := load(path)
	l.mu.Lock()
	defer l.mu.Unlock()
	for name, peaks := range m {
		if len(l.pages) < maxPages {
			p := &page{peaks: peaks[max(0, len(peaks)-peakDays):]}
			p.settle()
			l.pages[name] = p
		}
	}
	return err
}

func load(path string) (m map[string][]int, err error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return m, json.Unmarshal(b, &m)
}

// window counts what happened in the last while. It keeps two numbers, and
// takes the older one for the part of it that still falls within.
type window struct {
	at        int64
	cur, prev int
}

func (w *window) roll(now time.Time, span time.Duration) {
	at := now.UnixNano() / int64(span)
	switch at - w.at {
	case 0:
		return
	case 1:
		w.prev = w.cur
	default:
		w.prev = 0
	}
	w.at, w.cur = at, 0
}

func (w *window) add(now time.Time, span time.Duration) { w.roll(now, span); w.cur++ }

func (w *window) count(now time.Time, span time.Duration) float64 {
	w.roll(now, span)
	gone := float64(now.UnixNano()%int64(span)) / float64(span)
	return float64(w.cur) + float64(w.prev)*(1-gone)
}

// bucket hands out turns at a steady pace, and a minute's worth at once.
type bucket struct {
	left float64
	at   time.Time
}

func (b *bucket) take(now time.Time, perMinute float64) bool {
	if b.at.IsZero() || now.Sub(b.at) > time.Hour {
		b.left = perMinute
	} else {
		b.left = min(perMinute, b.left+now.Sub(b.at).Minutes()*perMinute)
	}
	b.at = now
	if b.left < 1 {
		return false
	}
	b.left--
	return true
}
