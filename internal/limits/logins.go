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
	maxTries    = 48 // remembered per visitor
	maxUnderway = 40 // different ones a visitor can have under way at once
	afterFail   = 10 // the same for one who failed in the last hour

	manyAccounts = 5  // failing for so many different ones is not forgetfulness
	manyFailures = 10 // of one visitor for one account in an hour
	underAttack  = 20 // failures by strangers, for one account in an hour or on one page in ten minutes
	usedUp       = 2  // failures in a day after which a stranger no longer goes first
	usedUpNet    = 10 // the same for everyone new in a network together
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
	Who       string // the visitor if it is a regular, and otherwise the address
	Addr, Net string
	Regular   bool
	Accounts  []uint64 // every field that may name it, so that none can hide it
	Secret    uint64   // accounts and password together, so that a repeat can be told from a guess
	Page      string
}

// Outcome is what the app made of it.
type Outcome int

const (
	Unknown  Outcome = iota
	Worked           // it let them in
	SamePage         // it sent them back to where they were
	Asked            // it asked for the password again
	Denied           // it said no
)

type try struct {
	accounts []uint64
	secret   uint64
	at       int64 // seconds
	made     Outcome
}

func (x *try) shares(accounts []uint64) bool {
	return slices.ContainsFunc(x.accounts, func(a uint64) bool { return slices.Contains(accounts, a) })
}

func (x *try) failed() bool { return x.made == Denied }

type visitor struct {
	tries  []try // the oldest first, one for each secret
	seen   int64
	failed int // since the time below, for a day
	since  int64
	member bool // has signed in
}

type account struct {
	fails         window
	goods         window
	first, others bucket
	good          int64 // when someone last signed in
	seen          int64
}

type page struct {
	fails, good, refused window
	first, others        bucket
	shut                 map[string]int64 // networks of regulars who signed in before, and now can't
	seen                 int64
	asks                 bool // for the password again, when it is wrong

	// Someone has signed in here. Until then nobody is blamed for not getting
	// in, since that may just be how this page answers.
	known bool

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

// Known reports whether people sign in on a page.
func (l *Logins) Known(name string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	p := l.pages[name]
	return p != nil && p.known
}

// Ask says whether an attempt may go to the app: "" or the reason why it has to
// wait. Whoever gets "" has to call Done.
func (l *Logins) Ask(t Try, now time.Time) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	at := now.Unix()
	v, p := l.visitor(t.Who, at), l.page(t.Page, at)
	fails, underway, last, repeat, signedIn, tripped := 0, 0, int64(0), false, false, false
	for i := range v.tries {
		x := &v.tries[i]
		if x.secret == t.Secret {
			repeat = true
			if x.made == Worked {
				return ""
			}
		}
		recent := x.failed() && at-x.at < seconds(hour)
		tripped = tripped || recent
		if x.made == Unknown && at-x.at < 120 {
			underway++
		}
		if !x.shares(t.Accounts) && len(x.accounts)+len(t.Accounts) > 0 {
			continue
		}
		if x.made == Worked {
			signedIn = true
			continue
		}
		last = max(last, x.at)
		if recent {
			fails++
		}
	}
	if fails >= manyFailures && at-last < 60 {
		return Again
	}
	if most := maxUnderway; !repeat && (underway >= most || (tripped && underway >= afterFail)) {
		return Parallel
	}
	if !t.Regular && !signedIn {
		if why := l.queue(t, v, p, now); why != "" {
			return why
		}
	}
	if !repeat {
		v.add(try{t.Accounts, t.Secret, at, Unknown})
	}
	return ""
}

// queue makes strangers take turns while an account or a page is under attack.
// Those who haven't failed yet have a queue of their own, or an attacker would
// keep everyone else out. It is wide, so that the attacker's addresses soon
// belong in the other one. A network is easy to fill with addresses, so what
// is true for a few of those is true for all.
func (l *Logins) queue(t Try, v *visitor, p *page, now time.Time) string {
	at := now.Unix()
	net := l.visitor(t.Net, at)
	clean := func(accounts []uint64) bool {
		mine := func(x try) bool { return x.failed() && (accounts == nil || x.shares(accounts)) }
		return !slices.ContainsFunc(v.tries, mine) && !slices.ContainsFunc(net.tries, mine)
	}
	if at-net.since > seconds(day) {
		net.failed = 0
	}
	for _, name := range t.Accounts {
		a := l.accounts[name]
		if a == nil || !a.attacked(now) {
			continue
		}
		perMinute, b := 1.0, &a.others
		if net.failed < usedUpNet && clean(t.Accounts) {
			perMinute, b = 6, &a.first
		}
		if !b.take(now, perMinute) {
			return Account
		}
	}
	if !p.guarded(now) {
		return ""
	}
	perMinute, b := max(6, float64(p.normal)/5), &p.others
	if v.failed < usedUp && net.failed < usedUpNet {
		perMinute, b = max(30, 3*float64(p.normal)), &p.first
	}
	if !b.take(now, perMinute) {
		p.refused.add(now, slot)
		return Crowded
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
	switch how {
	case SamePage:
		if how = Unknown; p.asks { // so this is what it does when the password is right
			how = Worked
		}
	case Asked:
		p.asks = true
		if how = Unknown; p.known {
			how = Denied
		}
	}
	i := slices.IndexFunc(v.tries, func(x try) bool { return x.secret == t.Secret })
	switch {
	case how == Unknown:
		if i >= 0 && v.tries[i].made == Unknown {
			v.tries = slices.Delete(v.tries, i, i+1)
		}
		return false
	case how == Worked:
		l.worked(t, v, p, now)
		return false
	case i >= 0 && v.tries[i].failed(): // the same again, such as by a program with an old password
		v.tries[i].at = at
		return false
	case i >= 0:
		v.tries[i].made, v.tries[i].at = Denied, at
	default:
		v.add(try{t.Accounts, t.Secret, at, Denied})
	}
	if t.Regular {
		if v.member && len(p.shut) < 100 {
			if p.shut == nil {
				p.shut = map[string]int64{}
			}
			p.shut[t.Net] = at
		}
	} else {
		v.fail(at)
		if t.Net != t.Who {
			net := l.visitor(t.Net, at)
			net.add(try{t.Accounts, t.Secret, at, Denied})
			net.fail(at)
		}
		p.fails.add(now, slot)
		for _, name := range t.Accounts {
			l.account(name, at).fails.add(now, hour)
		}
	}
	p.note(now)
	return !p.broken(at, now) && v.stuffing(at)
}

func (l *Logins) worked(t Try, v *visitor, p *page, now time.Time) {
	at := now.Unix()
	p.known = true
	if !v.worked(t, at) {
		return // Basic authentication does this with every request
	}
	if t.Who != t.Addr { // it speaks for the address too
		l.visitor(t.Addr, at).worked(t, at)
	}
	// An account counts once, or an attacker could make up for failures by
	// signing in to one of their own over and over.
	fresh := len(t.Accounts) == 0
	for _, name := range t.Accounts {
		a := l.account(name, at)
		a.goods.add(now, hour)
		fresh = fresh || at-a.good > seconds(slot)
	}
	for _, name := range t.Accounts {
		l.account(name, at).good = at
	}
	if fresh {
		p.good.add(now, slot)
		p.note(now)
	}
}

// attacked reports whether strangers keep failing for an account. If many get in
// as well, it isn't an account but something every visitor sends.
func (a *account) attacked(now time.Time) bool {
	n := a.fails.count(now, hour)
	return n >= underAttack && n > 3*a.goods.count(now, hour)
}

func (v *visitor) fail(at int64) {
	if at-v.since > seconds(day) {
		v.failed, v.since = 0, at
	}
	v.failed++
}

func (v *visitor) stuffing(at int64) bool {
	var bad [][]uint64
	good, fails := 0, 0
	for i := range v.tries {
		x := &v.tries[i]
		switch {
		case len(x.accounts) == 0 || at-x.at >= seconds(hour):
		case x.failed():
			if !slices.ContainsFunc(bad, func(b []uint64) bool { return slices.Equal(b, x.accounts) }) {
				bad = append(bad, x.accounts)
			}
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
	v.member = true
	for i := range v.tries {
		if x := &v.tries[i]; x.secret == t.Secret && x.made == Worked {
			recent := at-x.at <= seconds(slot)
			x.at = at
			return !recent
		}
	}
	v.tries = slices.DeleteFunc(v.tries, func(x try) bool {
		same := x.secret == t.Secret || x.shares(t.Accounts)
		if same && x.failed() {
			v.failed = max(0, v.failed-1)
		}
		return same
	})
	v.add(try{t.Accounts, t.Secret, at, Worked})
	return true
}

// broken reports whether nobody can sign in any more, also those who always
// could, in several places. Then the app is to blame, and nobody else.
func (p *page) broken(at int64, now time.Time) bool {
	n := 0
	for net, when := range p.shut {
		if at-when <= seconds(slot) {
			n++
		} else {
			delete(p.shut, net)
		}
	}
	return n >= 3 && p.good.count(now, slot) == 0
}

// guarded reports whether far more sign-ins fail than normal. Refused ones
// count, so it lasts as long as the attack.
func (p *page) guarded(now time.Time) bool {
	bad := p.fails.count(now, slot) + p.refused.count(now, slot)
	return bad > max(underAttack, 3*float64(p.normal)) && bad > 2*p.good.count(now, slot) && !p.broken(now.Unix(), now)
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
	if good := p.good.count(now, slot); !p.guarded(now) { // failures count as far as there are successes, or attackers could raise it
		p.peak = max(p.peak, int(good+min(good, p.fails.count(now, slot))))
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
			evict(l.pages, func(p *page) int64 {
				if !p.known {
					return p.seen - seconds(peakDays*day)
				}
				return p.seen
			})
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

type saved struct {
	Asks  bool  `json:"asks,omitempty"`
	Peaks []int `json:"peaks,omitempty"`
}

// Save writes down on which pages people sign in, and what is normal there. The
// rest is forgotten in a restart.
func (l *Logins) Save(path string) error {
	l.mu.Lock()
	keep := map[string]saved{}
	for name, p := range l.pages {
		if p.known {
			keep[name] = saved{p.asks, slices.Clone(p.peaks)}
		}
	}
	l.mu.Unlock()
	old, _ := load(path)
	if maps.EqualFunc(keep, old, func(a, b saved) bool { return a.Asks == b.Asks && slices.Equal(a.Peaks, b.Peaks) }) {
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
	for name, x := range m {
		if len(l.pages) < maxPages {
			p := &page{known: true, asks: x.Asks, peaks: x.Peaks[max(0, len(x.Peaks)-peakDays):]}
			p.settle()
			l.pages[name] = p
		}
	}
	return err
}

func load(path string) (m map[string]saved, err error) {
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
