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
	maxTries    = 48  // failures and attempts under way, remembered per visitor
	maxWins     = 300 // accounts that a visitor, or all at an address, signed in to
	maxUnderway = 40  // different ones a visitor can have under way at once

	manyAccounts = 5  // failing for so many different ones is not forgetfulness
	manyFailures = 10 // of one visitor for one account in an hour
	underAttack  = 20 // failures by strangers, for one account in an hour or on one page in ten minutes
	usedUp       = 2  // failures in a day after which someone no longer goes first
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
	Foreign   bool   // maybe sent by another website
	Named     bool   // the address says that people sign in there
	Known     bool   // the address has been in good use for a day
	People    int    // who came back to it lately, as far as we can tell
	Unread    bool   // we couldn't read all of it, so it may not be a sign-in at all
	Names     []Name // every field that may name the account
	Password  uint64
	Page      string

	accounts []uint64 // those of the names that count
	secret   uint64   // with the password, so that a repeat can be told from a guess
}

// Name is a field that may name the account.
type Name struct {
	Field string
	Rank  int // how likely that is; 1 is the likeliest
	Value uint64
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
	first    int64 // when it worked for the first time
}

func (x *try) shares(accounts []uint64) bool {
	return slices.ContainsFunc(x.accounts, func(a uint64) bool { return slices.Contains(accounts, a) })
}

func (x *try) failed() bool { return x.made == Denied }

type visitor struct {
	tries  []try // the oldest first, one for each secret
	wins   []try // the same for those that worked
	seen   int64
	failed int // since the time below, for a day
	since  int64
	turns  bucket
}

type account struct {
	passwords     []uint64 // that worked; an account has one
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

	// Someone has signed in here twice, or once if it is called that. Until then nobody is blamed for not
	// getting in, since that may just be how this page answers, or it is for
	// signing up.
	known bool
	used  map[string]int // fields that successful attempts had
	wins  int            // how many those are

	// The busiest ten minutes of each day, leaving out attacks.
	day    int64
	peak   int
	peaks  []int
	normal int
	on     bool // guarded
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
	l.choose(&t, p)
	if t.Foreign && v.stuffing(at) {
		return Again // whoever it is can't be blocked for it
	}
	fails, underway, last, repeat, signedIn := 0, 0, int64(0), false, false
	for i := range v.wins {
		if v.wins[i].secret == t.secret {
			return ""
		}
		signedIn = signedIn || v.wins[i].shares(t.accounts)
	}
	for i := range v.tries {
		x := &v.tries[i]
		repeat = repeat || x.secret == t.secret
		if x.made == Unknown && at-x.at < 120 {
			underway++
		}
		if !x.shares(t.accounts) && len(x.accounts)+len(t.accounts) > 0 {
			continue
		}
		last = max(last, x.at)
		if x.failed() && at-x.at < seconds(hour) {
			fails++
		}
	}
	if fails >= manyFailures && at-last < 60 {
		return Again
	}
	if !repeat && underway >= maxUnderway {
		return Parallel
	}
	// Someone with a stock of old cookies has to take turns, and so has whoever
	// else at that address keeps failing. Nobody else there notices.
	if t.Regular && v.failedToday(at) >= usedUp {
		all := l.visitor(t.regulars(), at)
		if (all.stuffing(at) || all.guesses(t.accounts, at) >= 2*manyFailures) && !all.turns.take(now, 6) {
			return Again
		}
	}
	if !t.Regular && !signedIn {
		if v.stuffing(at) && !repeat && !v.turns.take(now, 6) {
			return Crowded
		}
		if why := l.queue(t, v, p, now); why != "" {
			return why
		}
	}
	if !repeat {
		v.add(try{t.accounts, t.secret, at, Unknown, 0})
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
	for _, name := range t.accounts {
		a := l.accounts[name]
		if a == nil || !a.attacked(now) {
			continue
		}
		perMinute, b := 1.0, &a.others
		if net.failedToday(at) < usedUpNet && clean(t.accounts) {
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
	if v.failedToday(at) < usedUp && net.failedToday(at) < usedUpNet {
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
	l.choose(&t, p)
	switch how {
	case SamePage:
		if how = Unknown; p.asks { // so this is what it does when the password is right
			how = Worked
		}
	case Asked:
		p.asks = true
		how = Denied
	}
	if (how == Denied && !p.known) || (how == Worked && t.Unread) {
		how = Unknown
	}
	i := slices.IndexFunc(v.tries, func(x try) bool { return x.secret == t.secret })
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
		v.add(try{t.accounts, t.secret, at, Denied, 0})
	}
	v.fail(at)
	if t.Regular {
		if len(p.shut) < 100 {
			if p.shut == nil {
				p.shut = map[string]int64{}
			}
			p.shut[t.Net] = at
		}
		l.visitor(t.regulars(), at).add(try{t.accounts, t.secret, at, Denied, 0})
	} else {
		if t.Net != t.Who {
			net := l.visitor(t.Net, at)
			net.add(try{t.accounts, t.secret, at, Denied, 0})
			net.fail(at)
		}
		p.fails.add(now, slot)
		for _, name := range t.accounts {
			l.account(name, at).fails.add(now, hour)
		}
	}
	p.note(now)
	// Many people at one address may all have the wrong password, or the app may
	// be to blame. Then they take turns, which is all there is to it.
	return v.stuffing(at) && t.People < 10 && !((t.Known || len(v.wins) > 0) && p.broken(at, now))
}

func (l *Logins) worked(t Try, v *visitor, p *page, now time.Time) {
	at := now.Unix()
	// Signing up works once, and signing in again and again.
	p.known = p.known || t.Named
	for i := range v.wins {
		if x := &v.wins[i]; x.secret == t.secret && at-x.first >= 60 {
			p.known = true
		}
	}
	for _, name := range t.accounts {
		if a := l.accounts[name]; a != nil && a.good > 0 && at-a.good >= 60 && slices.Contains(a.passwords, t.Password) {
			p.known = true
		}
	}
	if !v.worked(t, at) {
		return // Basic authentication does this with every request
	}
	if p.wins++; p.used == nil {
		p.used = map[string]int{}
	}
	for _, n := range t.Names {
		if len(p.used) < 32 || p.used[n.Field] > 0 {
			p.used[n.Field]++
		}
	}
	if p.wins >= 1000 {
		p.wins /= 2
		for name := range p.used {
			p.used[name] /= 2
		}
	}
	if t.Who != t.Addr { // it speaks for the address too
		l.visitor(t.Addr, at).worked(t, at)
	}
	if t.Regular {
		l.visitor(t.regulars(), at).worked(t, at)
	}
	// An account counts once, or an attacker could make up for failures by
	// signing in to one of their own over and over.
	fresh := len(t.accounts) == 0
	for _, name := range t.accounts {
		a := l.account(name, at)
		a.goods.add(now, hour)
		if len(a.passwords) < 3 && !slices.Contains(a.passwords, t.Password) {
			a.passwords = append(a.passwords, t.Password)
		}
		fresh = fresh || at-a.good > seconds(slot)
	}
	for _, name := range t.accounts {
		l.account(name, at).good = at
	}
	if fresh {
		p.good.add(now, slot)
		p.note(now)
	}
}

// attacked reports whether strangers keep failing for an account. If several
// passwords work, it isn't an account but something every visitor sends.
func (a *account) attacked(now time.Time) bool {
	n := a.fails.count(now, hour)
	return len(a.passwords) < 3 && n >= underAttack && n > 3*a.goods.count(now, hour)
}

// choose picks the fields that name the account: those that people who got in
// sent as well, so that made-up ones can't hide the real one, and of those the
// likeliest.
func (l *Logins) choose(t *Try, p *page) {
	names := t.Names
	if p.wins > 0 {
		var real []Name
		for _, n := range names {
			if 2*p.used[n.Field] >= p.wins {
				real = append(real, n)
			}
		}
		if len(real) > 0 {
			names = real
		}
	}
	t.accounts = nil
	t.secret = t.Password
	best := 99
	for _, n := range names {
		best = min(best, n.Rank)
	}
	for _, n := range names {
		if n.Rank == best && len(t.accounts) < 4 {
			t.accounts = append(t.accounts, n.Value)
			t.secret = t.secret*1099511628211 + n.Value
		}
	}
}

// regulars is where all regulars at an address count together.
func (t *Try) regulars() string { return "r|" + t.Addr }

// guesses counts the passwords tried for an account in the last hour.
func (v *visitor) guesses(accounts []uint64, at int64) (n int) {
	for i := range v.tries {
		if x := &v.tries[i]; x.failed() && at-x.at < seconds(hour) && x.shares(accounts) {
			n++
		}
	}
	return n
}

func (v *visitor) failedToday(at int64) int {
	if at-v.since > seconds(day) {
		return 0
	}
	return v.failed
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
	for i := range v.wins {
		if x := &v.wins[i]; len(x.accounts) > 0 && at-x.at < seconds(hour) {
			good++
		}
	}
	for i := range v.tries {
		x := &v.tries[i]
		switch {
		case len(x.accounts) == 0 || at-x.at >= seconds(hour):
		case x.failed():
			if !slices.ContainsFunc(bad, func(b []uint64) bool { return slices.Equal(b, x.accounts) }) {
				bad = append(bad, x.accounts)
			}
			fails++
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
	for i := range v.wins {
		if x := &v.wins[i]; x.secret == t.secret {
			recent := at-x.at <= seconds(slot)
			x.at = at
			return !recent
		}
	}
	same := func(x try) bool { // and not just one of them, or an account of one's own would help
		return x.secret == t.secret || slices.Equal(x.accounts, t.accounts)
	}
	v.tries = slices.DeleteFunc(v.tries, func(x try) bool {
		gone := same(x) || len(x.accounts) == 0
		if gone && x.failed() {
			v.failed = max(0, v.failed-1)
		}
		return gone
	})
	v.wins = slices.DeleteFunc(v.wins, same)
	if len(v.wins) >= maxWins {
		v.wins = slices.Delete(v.wins, 0, 1)
	}
	v.wins = append(v.wins, try{t.accounts, t.secret, at, Worked, at})
	return true
}

// broken reports whether nobody can sign in any more, also regulars in several
// places. Then the app is to blame, and not they. It is no excuse for strangers,
// or attackers could make it seem so.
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

// guarded reports whether far more sign-ins fail than normal. Refused ones show
// that an attack goes on, but only what got through shows whether it is one: after
// an outage everyone comes back at once.
func (p *page) guarded(now time.Time) bool {
	fails, good := p.fails.count(now, slot), p.good.count(now, slot)
	busy := fails+p.refused.count(now, slot) > max(underAttack, 3*float64(p.normal))
	p.on = busy && (fails > 2*good || (p.on && fails > good))
	return p.on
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
	old := func(x try) bool { return at-x.at > seconds(day) }
	v.tries, v.wins = slices.DeleteFunc(v.tries, old), slices.DeleteFunc(v.wins, old)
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
			evict(l.pages, func(p *page) int64 { // where people sign in all the time matters most
				if !p.known {
					return p.seen - seconds(peakDays*day)
				}
				return p.seen + int64(p.wins)*seconds(hour)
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
	Asks   bool     `json:"asks,omitempty"`
	Peaks  []int    `json:"peaks,omitempty"`
	Fields []string `json:"fields,omitempty"` // that name the account, perhaps
}

func (p *page) save() saved {
	s := saved{Asks: p.asks, Peaks: slices.Clone(p.peaks)}
	for _, name := range slices.Sorted(maps.Keys(p.used)) {
		if 2*p.used[name] >= p.wins {
			s.Fields = append(s.Fields, name)
		}
	}
	return s
}

// Save writes down on which pages people sign in, and what is normal there. The
// rest is forgotten in a restart.
func (l *Logins) Save(path string) error {
	l.mu.Lock()
	keep := map[string]saved{}
	for name, p := range l.pages {
		if p.known {
			keep[name] = p.save()
		}
	}
	l.mu.Unlock()
	old, _ := load(path)
	if maps.EqualFunc(keep, old, func(a, b saved) bool {
		return a.Asks == b.Asks && slices.Equal(a.Peaks, b.Peaks) && slices.Equal(a.Fields, b.Fields)
	}) {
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
			p := &page{known: true, asks: x.Asks, peaks: x.Peaks[max(0, len(x.Peaks)-peakDays):], wins: 1, used: map[string]int{}}
			for _, f := range x.Fields {
				p.used[f] = 1
			}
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
	switch {
	case at <= w.at: // a request that took long tells of an earlier time
		return
	case at == w.at+1:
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
	if now.UnixNano()/int64(span) < w.at {
		gone = 0
	}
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
		b.left = min(perMinute, b.left+max(0, now.Sub(b.at).Minutes())*perMinute)
	}
	if now.After(b.at) {
		b.at = now
	}
	if b.left < 1 {
		return false
	}
	b.left--
	return true
}
