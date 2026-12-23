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
	maxTries    = 48        // failures and attempts under way, remembered per visitor
	maxWins     = 300       // accounts that a visitor, or all at an address, signed in to
	maxUnderway = 40        // different ones a visitor can have under way at once, and one more for everybody at the address
	maxBranches = 64        // of a page
	maxKept     = 2_000_000 // failures and successes of all visitors together, some 80 bytes each

	manyAccounts = 5  // failing for so many different ones is not forgetfulness
	manyFailures = 10 // of one visitor for one account in an hour
	underAttack  = 20 // failures by strangers, for one account in an hour or on one page in ten minutes
	usedUp       = 2  // failures in a day after which someone no longer goes first
	usedUpNet    = 10 // the same for everyone new in a network together
	peakDays     = 14
	maxVoid      = 3 // times a day that a password may turn out wrong after it worked
	fewSure      = 2 // passwords for one account that may have been right, for all we can tell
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
	Open      bool   // the app lets every website do that
	Named     bool   // the address says that people sign in there
	Known     bool   // the address has been in good use for a day
	People    int    // who came back to it lately, as far as we can tell
	Unread    bool   // we couldn't read it, so it may not be a sign-in at all
	Partly    bool   // we couldn't read all of it, so another name and password may count
	Once      uint64 // a number that no other attempt has
	Branch    uint64 // what the page was asked to do, if it was told: it may be something else than signing in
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
	SamePage         // it sent them to the page they asked for
	Unsure           // it sent them somewhere that says nothing, such as back to where they came from
	Asked            // it asked for the password again
	SentBack         // it sent them to where people sign in, which may be what they asked for
	Denied           // it said no
)

type try struct {
	accounts []uint64
	secret   uint64
	at       int64 // seconds
	made     Outcome
	first    int64 // when it worked for the first time
	on       *page
	sure     bool // that it worked: the page turns people down as well, asked the same way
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
	void   int // the same, for passwords that had worked
	since  int64
	turns  bucket
	kept   int // how many of those above were counted in all
}

type account struct {
	fails         window
	first, others bucket
	seen          int64
}

// success is what an account did well on one page. On another page it would say
// nothing: many pages don't look at a name and a password.
type success struct {
	passwords []uint64 // that worked; an account has one
	goods     window
	good      int64 // when someone last signed in
	seen      int64
}

type page struct {
	fails, good, refused window
	first, others        bucket
	shut                 map[string]int64 // networks of regulars who signed in before, and now can't
	seen                 int64
	asks                 bool            // for the password again, when it is wrong
	branches             map[uint64]bool // those in which it has turned someone down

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
	went     map[uint64]*success
	pages    map[string]*page
	kept     int
}

func NewLogins() *Logins {
	return &Logins{visitors: map[string]*visitor{}, accounts: map[uint64]*account{}, went: map[uint64]*success{}, pages: map[string]*page{}}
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
	t.other(v, p)
	fails, underway, last, repeat := 0, 0, int64(0), false
	if x := v.win(t.secret, p); x != nil && x.sure && v.void < maxVoid+t.People {
		return ""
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
	if !repeat && underway >= maxUnderway+t.People {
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
	if !t.Regular {
		if v.stuffing(at) && !repeat {
			if t.Foreign && !t.Open {
				return Again // whoever it is can't be blocked for it
			}
			if !v.turns.take(now, 6) {
				return Crowded
			}
		}
		if why := l.queue(t, v, p, now); why != "" {
			return why
		}
	}
	if !repeat {
		v.add(try{accounts: t.accounts, secret: t.secret, at: at, on: p})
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
		if a == nil || !a.attacked(l.went[on(name, t.Page)], now) {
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
	t.other(v, p)
	switch how {
	case SamePage:
		if how = Unsure; p.asks { // so this is what it does when the password is right
			how = Worked
		}
	case Asked:
		p.asks = true
		how = Denied
		p.turnsDown(t.Branch)
	case Denied:
		p.turnsDown(t.Branch)
	case SentBack:
		how = Denied
	}
	i := slices.IndexFunc(v.tries, func(x try) bool { return x.secret == t.secret })
	if how == Unsure {
		if !p.known || len(t.accounts) == 0 {
			how = Unknown
		} else if v.mostlyWrong(t, at) {
			how = Denied
		} else {
			if i < 0 {
				v.add(try{accounts: t.accounts, secret: t.secret, on: p})
				i = len(v.tries) - 1
			}
			if x := &v.tries[i]; !x.failed() {
				x.made, x.at = Unsure, at
			}
			return false
		}
	}
	if (how == Denied && !p.known) || (how == Worked && t.Unread) {
		how = Unknown
	}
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
		v.add(try{accounts: t.accounts, secret: t.secret, at: at, made: Denied, on: p})
	}
	if x := v.win(t.secret, p); x != nil { // a new password, or it hadn't worked at all
		v.wins = slices.DeleteFunc(v.wins, func(x try) bool { return x.secret == t.secret && x.on == p })
		v.today(at)
		v.void++
	}
	v.fail(at)
	if t.Regular {
		if p.shut == nil {
			p.shut = map[string]int64{}
		}
		if len(p.shut) >= 100 {
			maps.DeleteFunc(p.shut, func(_ string, when int64) bool { return at-when > seconds(slot) })
		}
		if len(p.shut) < 100 {
			p.shut[t.Net] = at
		}
		l.visitor(t.regulars(), at).add(try{accounts: t.accounts, secret: t.secret, at: at, made: Denied, on: p})
	} else {
		if t.Net != t.Who {
			net := l.visitor(t.Net, at)
			net.add(try{accounts: t.accounts, secret: t.secret, at: at, made: Denied, on: p})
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
	return v.stuffing(at) && t.People < 10 && !((t.Known || v.gotIn()) && p.broken(at, now))
}

func (l *Logins) worked(t Try, v *visitor, p *page, now time.Time) {
	at := now.Unix()
	// Signing up works once, and signing in again and again.
	p.known = p.known || t.Named
	if x := v.win(t.secret, p); x != nil && at-x.first >= 60 {
		p.known = true
	}
	for _, name := range t.accounts {
		if a := l.went[on(name, t.Page)]; a != nil && a.good > 0 && at-a.good >= 60 && slices.Contains(a.passwords, t.Password) {
			p.known = true
		}
	}
	// A page may do other things too, such as sending a new password, whatever
	// the name and the password are. Until it has turned someone down who asked
	// for the same, that it worked says little.
	sure := (t.Branch == 0 || p.branches[t.Branch]) && v.void < maxVoid+t.People
	if !v.worked(t, p, at, sure) {
		return // Basic authentication does this with every request
	}
	if t.Who != t.Addr { // it speaks for the address too
		l.visitor(t.Addr, at).worked(t, p, at, sure)
	}
	if t.Regular {
		l.visitor(t.regulars(), at).worked(t, p, at, sure)
	}
	if sure {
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
	}
	// An account counts once, or an attacker could make up for failures by
	// signing in to one of their own over and over.
	fresh := len(t.accounts) == 0
	for _, name := range t.accounts {
		a := l.success(on(name, t.Page), at)
		if sure {
			a.goods.add(now, hour)
			if len(a.passwords) < 3 && !slices.Contains(a.passwords, t.Password) {
				a.passwords = append(a.passwords, t.Password)
			}
		}
		fresh = fresh || at-a.good > seconds(slot)
	}
	for _, name := range t.accounts {
		l.success(on(name, t.Page), at).good = at
	}
	if fresh {
		p.good.add(now, slot)
		p.note(now)
	}
}

// attacked reports whether strangers keep failing for an account. If several
// passwords work, it isn't an account but something every visitor sends.
func (a *account) attacked(went *success, now time.Time) bool {
	n := a.fails.count(now, hour)
	return n >= underAttack && (went == nil || len(went.passwords) < 3 && n > 3*went.goods.count(now, hour))
}

// on is the number of an account on a page.
func on(account uint64, page string) uint64 {
	for _, b := range []byte(page) {
		account = (account ^ uint64(b)) * 1099511628211
	}
	return account
}

// other prepares for a name and password that we couldn't see, once the ones we
// did see are known: an attacker may put the same in front each time.
func (t *Try) other(v *visitor, p *page) {
	if t.Partly && (v.win(t.secret, p) != nil || slices.ContainsFunc(v.tries, func(x try) bool { return x.failed() && x.secret == t.secret })) {
		t.Unread, t.accounts, t.secret = true, nil, t.Once
	}
}

func (p *page) turnsDown(branch uint64) {
	if branch != 0 && len(p.branches) < maxBranches {
		if p.branches == nil {
			p.branches = map[uint64]bool{}
		}
		p.branches[branch] = true
	}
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
	v.today(at)
	return v.failed
}

func (v *visitor) today(at int64) {
	if at-v.since > seconds(day) {
		v.failed, v.void, v.since = 0, 0, at
	}
}

func (v *visitor) fail(at int64) {
	v.today(at)
	v.failed++
}

// win finds a password that worked on a page.
func (v *visitor) win(secret uint64, p *page) *try {
	for i := range v.wins {
		if x := &v.wins[i]; x.secret == secret && x.on == p {
			return x
		}
	}
	return nil
}

func (v *visitor) gotIn() bool {
	return slices.ContainsFunc(v.wins, func(x try) bool { return x.sure })
}

// mostlyWrong reports whether an attempt must have failed although the answer
// doesn't say so: an account has one password, and one address isn't that many
// people.
func (v *visitor) mostlyWrong(t Try, at int64) bool {
	passwords, accounts := 0, [][]uint64{t.accounts}
	for i := range v.tries {
		x := &v.tries[i]
		if x.secret == t.secret || len(x.accounts) == 0 || at-x.at >= seconds(hour) || (x.made != Unsure && !x.failed()) {
			continue
		}
		if x.shares(t.accounts) {
			passwords++
		}
		if x.made == Unsure && !slices.ContainsFunc(accounts, func(a []uint64) bool { return slices.Equal(a, x.accounts) }) {
			accounts = append(accounts, x.accounts)
		}
	}
	return passwords >= fewSure || len(accounts) > 2*(manyFailures+t.People)
}

// stuffing reports whether someone fails for one account after another. What
// went well on a page only makes up for failures there.
func (v *visitor) stuffing(at int64) bool {
	count := func(on *page) (accounts, fails int) {
		var bad [][]uint64
		for i := range v.tries {
			x := &v.tries[i]
			if len(x.accounts) == 0 || at-x.at >= seconds(hour) || !x.failed() || (on != nil && x.on != on) {
				continue
			}
			if !slices.ContainsFunc(bad, func(b []uint64) bool { return slices.Equal(b, x.accounts) }) {
				bad = append(bad, x.accounts)
			}
			fails++
		}
		return len(bad), fails
	}
	all, _ := count(nil)
	if all < manyAccounts {
		return false
	}
	good := map[*page]int{}
	for i := range v.wins {
		if x := &v.wins[i]; x.sure && len(x.accounts) > 0 && at-x.at < seconds(hour) {
			good[x.on]++
		}
	}
	if len(good) == 0 {
		return true
	}
	all = 0
	done := map[*page]bool{}
	for i := range v.tries {
		if on := v.tries[i].on; !done[on] {
			done[on] = true
			if accounts, fails := count(on); fails > 3*good[on] {
				all += accounts
			}
		}
	}
	return all >= manyAccounts
}

func (v *visitor) add(x try) {
	if len(v.tries) >= maxTries {
		v.tries = slices.Delete(v.tries, 0, 1)
	}
	v.tries = append(v.tries, x)
}

// worked notes that an account was signed in to, and forgives what went before
// on that page. It returns false if that was so a moment ago as well.
func (v *visitor) worked(t Try, p *page, at int64, sure bool) bool {
	if x := v.win(t.secret, p); x != nil {
		recent := at-x.at <= seconds(slot) && x.sure == sure
		x.at, x.sure = at, sure
		return !recent
	}
	same := func(x try) bool { // and not just one of them, or an account of one's own would help
		return x.on == p && (x.secret == t.secret || slices.Equal(x.accounts, t.accounts))
	}
	v.tries = slices.DeleteFunc(v.tries, func(x try) bool {
		gone := same(x) || (len(x.accounts) == 0 && x.on == p)
		if gone && x.failed() {
			if !sure {
				return false
			}
			v.failed = max(0, v.failed-1)
		}
		return gone
	})
	v.wins = slices.DeleteFunc(v.wins, func(x try) bool { return same(x) && (sure || !x.sure) })
	if len(v.wins) >= maxWins {
		v.wins = slices.Delete(v.wins, 0, 1)
	}
	v.wins = append(v.wins, try{accounts: t.accounts, secret: t.secret, at: at, made: Worked, first: at, on: p, sure: sure})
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
			l.forget()
		}
		v = &visitor{}
		l.visitors[who] = v
	}
	v.seen = at
	old := func(x try) bool { return at-x.at > seconds(day) }
	v.tries, v.wins = slices.DeleteFunc(v.tries, old), slices.DeleteFunc(v.wins, old)
	n := len(v.tries) + len(v.wins)
	l.kept, v.kept = l.kept+n-v.kept, n
	for l.kept > maxKept && len(l.visitors) > 1 {
		l.forget()
	}
	return v
}

// forget drops someone who hasn't been there for long.
func (l *Logins) forget() {
	if v := evict(l.visitors, func(v *visitor) int64 { return v.seen }); v != nil {
		l.kept -= v.kept
		v.kept = 0
	}
}

func (l *Logins) success(name uint64, at int64) *success {
	a := l.went[name]
	if a == nil {
		if len(l.went) >= maxAccounts {
			evict(l.went, func(a *success) int64 { return a.seen })
		}
		a = &success{}
		l.went[name] = a
	}
	a.seen = at
	return a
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
func evict[K comparable, V any](m map[K]V, worth func(V) int64) V {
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
	gone := m[victim]
	delete(m, victim)
	return gone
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
