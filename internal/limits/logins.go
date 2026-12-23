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
	"strings"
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
	maxTries    = 150       // failures, remembered per visitor
	maxWins     = 300       // accounts that a visitor, or all at an address, signed in to
	maxUnderway = 40        // different ones a visitor can have under way at once, and one more for everybody at the address
	maxKept     = 1_000_000 // failures and successes of all visitors together, some 100 bytes each

	manyAccounts = 5  // failing for so many different ones is not forgetfulness
	manyFailures = 10 // of one visitor for one account in an hour
	underAttack  = 20 // failures by strangers, for one account in an hour or on one page in ten minutes
	usedUp       = 2  // failures in a day after which someone no longer goes first
	usedUpNet    = 10 // the same for everyone new in a network together
	peakDays     = 14
	maxVoid      = 3 // times a day that a password may turn out wrong after it worked
	fewSure      = 2 // passwords for one account that may have been right, for all we can tell
	witnesses    = 3 // networks in which something has to be seen before it says how a page answers
	maxPlaces    = 32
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
	Aside     uint64 // what the page was told to do, if that may be something else than signing in
	Twice     bool   // a field came twice, with different names in it
	To        []Part // where the app sent them, if it did

	// What the request held that the app may go by: where they came from, a
	// field that says where to go next, or the page itself.
	Follows  []string // those that lead there
	Leaves   []string // those that lead elsewhere
	Names    []Name   // every field that may name the account
	Password uint64
	Page     string

	accounts []uint64 // those of the names that count
	secret   uint64   // with the password, so that a repeat can be told from a guess
}

// Name is a field that may name the account.
type Name struct {
	Field string
	Rank  int // how likely that is; 1 is the likeliest
	Value uint64
}

// Part is a piece of an address.
type Part struct {
	Shape string
	Value uint64 // the number it would have as the name of an account
}

// place is the address that the app sent them to, with their own name left out.
func (t *Try) place() string {
	var out []string
	for _, x := range t.To {
		if !t.Twice && slices.Contains(t.accounts, x.Value) { // or a made-up name in front could stand for any page
			x.Shape = "{own}"
		}
		out = append(out, x.Shape)
	}
	return strings.Join(out, "/")
}

// Outcome is what the app made of it.
type Outcome uint8

const (
	Unknown  Outcome = iota
	Worked           // it let them in
	Sent             // it sent them somewhere, and whether they are in depends on what that means
	Unsure           // its answer says nothing
	Refused          // it said no, maybe for another reason, such as a form that is too old
	Asked            // it asked for the password again
	SentBack         // it sent them to where people sign in, or said that something is wrong
	Denied           // it said no
)

type try struct {
	accounts []uint64
	secret   uint64
	at       int64  // seconds
	first    int64  // when it worked for the first time
	on       uint32 // which page
	made     Outcome
	sure     bool   // that it worked
	maybe    bool   // it failed, but that isn't certain, or it may have worked earlier today
	idle     bool   // the page wasn't known as one where people sign in
	to       uint32 // where it led, if that says nothing
	times    uint8  // that it led there, at least a minute apart, while the page wasn't known
}

func (x *try) shares(accounts []uint64) bool {
	return slices.ContainsFunc(x.accounts, func(a uint64) bool { return slices.Contains(accounts, a) })
}

func (x *try) failed() bool { return x.made == Denied }

// flight is an attempt that the app hasn't answered yet.
type flight struct {
	secret, account uint64
	at              int64
}

// witness is the first few networks in which something was seen.
type witness []string

func (w witness) with(net string, most int) witness {
	if len(w) >= most || slices.Contains(w, net) {
		return w
	}
	return append(w, net)
}

func (w witness) enough() bool { return len(w) >= witnesses }

// place is somewhere a page sends people after a sign-in.
type place struct {
	id    uint32
	in    witness // without having been asked to
	again witness // of those, where the same person then tried another password
	back  witness // because the request said so
}

// success reports whether people who end up there are in. After a failure most try
// again.
func (x *place) success() bool {
	return x.in.enough() && !x.back.enough() && 3*len(x.again) < len(x.in)
}

type visitor struct {
	tries  []try // that failed, or may have; the oldest first, one for each secret
	wins   []try // the same for those that worked
	flying []flight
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
	last          uint64 // password of which we couldn't tell whether it was right
	unsure        int64  // when that was
	seen          int64
}

// success is what an account did well on one page. On another page it would say
// nothing: many pages don't look at a name and a password.
type success struct {
	last      uint64   // password that worked
	passwords []uint64 // that worked; an account has one
	nets      []string // where they did
	goods     window
	good      int64 // when someone last signed in
	seen      int64
}

type page struct {
	fails, good, refused window
	first, others        bucket

	seen  int64
	id    uint32
	last  int64   // when someone got in
	twice witness // where people came back with the same password, although it always sends them back to where they were

	// How it answers. A single visitor can make a page do almost anything, so for
	// all of this it counts in how many networks it was seen.
	leaves map[string]witness // what it doesn't go by when a sign-in fails, so going by it means success
	turned map[uint64]witness // people down, when told to do this
	places map[string]*place  // where it sends people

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
	numbered uint32 // pages so far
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
	why := l.ask(t, v, p, now)
	if why == "" {
		v.flying = append(v.flying, flight{t.secret, t.account(), at})
	}
	return why
}

func (l *Logins) ask(t Try, v *visitor, p *page, now time.Time) string {
	at := now.Unix()
	if x := v.win(t.secret, p); x != nil && x.sure && v.void < maxVoid+t.People {
		return ""
	}
	fails, last, repeat, all, same := 0, int64(0), false, 0, 0
	for _, f := range v.flying {
		if f.secret == t.secret {
			repeat = true
			continue
		}
		all++
		if f.account == t.account() {
			same++
			last = max(last, f.at)
		}
	}
	for i := range v.tries {
		x := &v.tries[i]
		repeat = repeat || x.secret == t.secret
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
	if !repeat && (all >= maxUnderway+t.People || same >= maxUnderway) {
		return Parallel
	}
	// Someone with a stock of old cookies has to take turns, and so has whoever
	// else at that address keeps failing. Nobody else there notices.
	if t.Regular && v.failedToday(at) >= usedUp {
		all := l.visitor(t.regulars(), at)
		if (all.doubtful(t.People, at) || all.guesses(t.accounts, at) >= 2*manyFailures) && !all.turns.take(now, 6) {
			return Again
		}
	}
	if !repeat {
		if t.Foreign && !t.Open && v.guessing(at) {
			return Again // whoever it is can't be blocked for it, and no page of the app does this
		}
		if v.doubtful(t.People, at) && !v.turns.take(now, 6) {
			return Crowded
		}
	}
	if !t.Regular {
		return l.queue(t, v, p, now)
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
	if !v.landed(t.secret) && t.Partly {
		v.landed(t.Once)
	}
	t.other(v, p)
	v.triesAgain(t, p, at)
	led := uint32(0)
	if how == Sent {
		how, led = l.sent(t, p)
	}
	if how == Unknown || t.Unread && how < Refused {
		return false
	}
	if how >= Refused {
		if how > Refused {
			p.turnsDown(t)
		}
		if how = Denied; !p.known {
			return false
		}
	}
	if how == Unsure && !p.known {
		x := v.try(t.secret)                                        // signing up works once, and signing in again and again
		again := x != nil && x.idle && at-x.at >= 60 && x.to == led // and not to the form first, and then on
		if again {
			x.at = at
			x.times++
		}
		if again && slices.Contains(t.Follows, "referer") { // or it may just say that something is missing
			if x.times >= 2 {
				p.twice = p.twice.with(t.Net, witnesses)
			}
			again = p.twice.enough()
		}
		if p.known = t.Named || again; !p.known {
			if x == nil {
				v.add(try{accounts: t.accounts, secret: t.secret, at: at, on: p.id, made: Unsure, idle: true, to: led})
			}
			return false
		}
	}
	guess := how == Unsure && v.mustBeWrong(t, at)
	if how == Unsure && !guess {
		l.unsure(t, v, p, led, now)
		return false
	}
	if how == Worked {
		l.worked(t, v, p, led, now)
		return false
	}
	i := slices.IndexFunc(v.tries, func(x try) bool { return x.secret == t.secret })
	if i >= 0 && v.tries[i].failed() { // the same again, such as by a program with an old password
		v.tries[i].at = at
		return false
	}
	if i >= 0 {
		v.tries[i].made, v.tries[i].at, v.tries[i].maybe = Denied, at, true
	} else {
		v.add(try{accounts: t.accounts, secret: t.secret, at: at, made: Denied, on: p.id, maybe: guess})
	}
	if x := v.win(t.secret, p); x != nil && x.sure { // a new password, an outage, or it hadn't worked at all
		x.sure = false
		if v.today(at); at-p.last < 60 { // others do get in
			v.void++
		}
	}
	v.fail(at)
	if t.Regular {
		l.visitor(t.regulars(), at).add(try{accounts: t.accounts, secret: t.secret, at: at, made: Denied, on: p.id})
	} else {
		if t.Net != t.Who {
			net := l.visitor(t.Net, at)
			net.add(try{accounts: t.accounts, secret: t.secret, at: at, made: Denied, on: p.id})
			net.fail(at)
		}
		p.fails.add(now, slot)
		for _, name := range t.accounts {
			l.account(name, at).fails.add(now, hour)
		}
	}
	p.note(now)
	if !v.guessing(at) {
		return false
	}
	// Many people at one address may all have the wrong password, or the app may
	// be to blame. Then they take turns, which is all there is to it.
	if (t.Known || t.Who != t.Addr || v.mayBeIn()) && p.last < v.troubled(at) {
		return false
	}
	return t.Who != t.Addr || t.People < 10 && v.accounts(at) > t.People
}

// sent works out what it means that a page sent someone somewhere. If that is what
// the request asked for, most apps do so after a success and some after a failure.
func (l *Logins) sent(t Try, p *page) (Outcome, uint32) {
	where := t.place()
	x := p.places[where]
	if x == nil {
		if p.places == nil {
			p.places = map[string]*place{}
		}
		if len(p.places) >= maxPlaces {
			evict(p.places, func(x *place) int64 { return int64(len(x.in) + len(x.back)) })
		}
		x = &place{id: l.number()}
		p.places[where] = x
	}
	if len(t.Follows) > 0 {
		if !slices.ContainsFunc(t.Follows, func(what string) bool { return !p.leaves[what].enough() }) {
			return Worked, x.id
		}
		if !t.Foreign {
			x.back = x.back.with(t.Net, witnesses)
		}
		return Unsure, x.id
	}
	if !t.Foreign {
		x.in = x.in.with(t.Net, maxPlaces)
	}
	if x.success() {
		return Worked, x.id
	}
	return Unsure, x.id
}

// triesAgain notes that someone tries another password for the same account within
// a minute after they were sent somewhere, so they weren't in.
func (v *visitor) triesAgain(t Try, p *page, at int64) {
	if len(t.accounts) == 0 || t.Foreign {
		return
	}
	for _, all := range [][]try{v.tries, v.wins} {
		for i := range all {
			x := &all[i]
			if x.to == 0 || x.on != p.id || x.secret == t.secret || at-x.at > 60 || !slices.Equal(x.accounts, t.accounts) {
				continue
			}
			for _, where := range p.places {
				if where.id == x.to && len(where.in) < maxPlaces {
					where.again = where.again.with(t.Net, maxPlaces)
				}
			}
		}
	}
}

// turnsDown notes how a page answers when a sign-in fails.
func (p *page) turnsDown(t Try) {
	if len(t.accounts) == 0 || t.Foreign {
		return
	}
	if p.leaves == nil {
		p.leaves, p.turned = map[string]witness{}, map[uint64]witness{}
	}
	for _, what := range t.Leaves {
		if len(p.leaves) >= maxPlaces && p.leaves[what] == nil {
			evict(p.leaves, func(w witness) int64 { return int64(len(w)) })
		}
		p.leaves[what] = p.leaves[what].with(t.Net, witnesses)
	}
	if t.Aside != 0 {
		if len(p.turned) >= 64 && p.turned[t.Aside] == nil {
			clear(p.turned)
		}
		p.turned[t.Aside] = p.turned[t.Aside].with(t.Net, witnesses)
	}
}

// unsure notes an attempt of which nobody can tell how it ended.
func (l *Logins) unsure(t Try, v *visitor, p *page, led uint32, now time.Time) {
	at := now.Unix()
	i := slices.IndexFunc(v.tries, func(x try) bool { return x.secret == t.secret })
	if i < 0 {
		v.add(try{accounts: t.accounts, secret: t.secret, on: p.id, made: Unsure})
		i = len(v.tries) - 1
	}
	if v.tries[i].made == Unsure {
		v.tries[i].at, v.tries[i].idle, v.tries[i].to = at, false, led
	}
	fresh := false
	for _, name := range t.accounts {
		a := l.account(name, at)
		if !t.Regular && a.last != 0 && a.last != t.Password { // an account has one password, so one of these is wrong
			a.fails.add(now, hour)
		}
		fresh = fresh || at-a.unsure > seconds(slot)
		a.last, a.unsure = t.Password, at
	}
	if len(t.Follows) == 0 && !t.Foreign {
		p.last = at
	}
	if fresh { // it may well have worked, and then it is part of what is normal
		p.good.add(now, slot)
		p.note(now)
	}
}

func (l *Logins) worked(t Try, v *visitor, p *page, led uint32, now time.Time) {
	at := now.Unix()
	// Signing up works once, and signing in again and again.
	p.known = p.known || t.Named
	if x := v.win(t.secret, p); x != nil && at-x.first >= 60 {
		p.known = true
	}
	for _, name := range t.accounts {
		if a := l.went[on(name, t.Page)]; a != nil && a.good > 0 && at-a.good >= 60 && a.last == t.Password {
			p.known = true
		}
	}
	// A page may do other things too, such as sending a new password, whatever
	// the name and the password are.
	sure := (t.Aside == 0 || p.turned[t.Aside].enough()) && v.void < maxVoid+t.People
	if sure {
		p.last = at
	}
	if !v.worked(t, p, at, sure) {
		return // Basic authentication does this with every request
	}
	if x := v.win(t.secret, p); x != nil {
		x.to = led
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
		if a.last = t.Password; sure {
			a.goods.add(now, hour)
			if len(a.passwords) < 3 && !slices.Contains(a.passwords, t.Password) && !slices.Contains(a.nets, t.Net) {
				a.passwords, a.nets = append(a.passwords, t.Password), append(a.nets, t.Net)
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
// passwords work, in different places, it isn't an account but something every
// visitor sends.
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

// account is the first of the names, or 0.
func (t *Try) account() uint64 {
	if len(t.accounts) == 0 {
		return 0
	}
	return t.accounts[0]
}

// regulars is where all regulars at an address count together.
func (t *Try) regulars() string { return "r|" + t.Addr }

// accounts counts those that someone failed for in the last hour.
func (v *visitor) accounts(at int64) (n int) {
	for _, c := range v.tally(at) {
		n += len(c.bad)
	}
	return n
}

// troubled is when they failed the last few times. If nobody at all got in since,
// the app may be broken.
func (v *visitor) troubled(at int64) int64 {
	var when []int64
	for i := range v.tries {
		if x := &v.tries[i]; x.failed() {
			when = append(when, x.at)
		}
	}
	slices.Sort(when)
	return when[max(0, len(when)-manyAccounts)]
}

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

func (v *visitor) try(secret uint64) *try {
	if i := slices.IndexFunc(v.tries, func(x try) bool { return x.secret == secret }); i >= 0 {
		return &v.tries[i]
	}
	return nil
}

// win finds a password that worked on a page.
func (v *visitor) win(secret uint64, p *page) *try {
	for i := range v.wins {
		if x := &v.wins[i]; x.secret == secret && x.on == p.id {
			return x
		}
	}
	return nil
}

// mayBeIn reports whether someone there has signed in lately, for all we can tell.
func (v *visitor) mayBeIn() bool {
	return len(v.wins) > 0 || slices.ContainsFunc(v.tries, func(x try) bool { return x.made == Unsure || x.maybe })
}

// landed notes that the app has answered an attempt.
func (v *visitor) landed(secret uint64) bool {
	i := slices.IndexFunc(v.flying, func(f flight) bool { return f.secret == secret })
	if i < 0 {
		return false
	}
	v.flying = slices.Delete(v.flying, i, i+1)
	return true
}

// mustBeWrong reports whether an attempt has failed although the answer doesn't
// say so: an account has one password, and two others may have been right as well.
func (v *visitor) mustBeWrong(t Try, at int64) bool {
	n := 0
	for i := range v.tries {
		if x := &v.tries[i]; x.secret != t.secret && at-x.at < seconds(hour) && !x.idle && len(t.accounts) > 0 && (slices.Equal(x.accounts, t.accounts) || t.Twice && x.shares(t.accounts)) {
			n++
		}
	}
	return n >= fewSure
}

// tally is how sign-ins on one page went within the last hour, counted in
// accounts.
type tally struct {
	fails  int // passwords
	bad    [][]uint64
	good   int
	sure   int // of those, that they did work
	unsure [][]uint64
}

func (v *visitor) tally(at int64) map[uint32]*tally {
	all := map[uint32]*tally{}
	on := func(page uint32) *tally {
		if all[page] == nil {
			all[page] = &tally{}
		}
		return all[page]
	}
	add := func(to *[][]uint64, accounts []uint64) {
		if !slices.ContainsFunc(*to, func(a []uint64) bool { return slices.Equal(a, accounts) }) {
			*to = append(*to, accounts)
		}
	}
	for i := range v.tries {
		x := &v.tries[i]
		if at-x.at >= seconds(hour) || x.idle {
			continue
		}
		if len(x.accounts) == 0 { // a field that we don't know names the account
			if !x.failed() {
				c := on(x.on)
				c.unsure = append(c.unsure, []uint64{x.secret})
			}
			continue
		}
		if c := on(x.on); x.failed() && !x.maybe {
			c.fails++
			add(&c.bad, x.accounts)
		} else {
			add(&c.unsure, x.accounts)
		}
	}
	for i := range v.wins {
		x := &v.wins[i]
		if len(x.accounts) == 0 || at-x.at >= seconds(hour) {
			continue
		}
		c := on(x.on)
		if c.good++; x.sure {
			c.sure++
		}
	}
	return all
}

// guessing reports whether someone surely tries out passwords for one account
// after another: they fail far more often than they get in, or may have. It can
// get an address blocked, so all doubt is in their favour. What went well on one
// page makes up for nothing on another, since many pages don't look at a
// password.
func (v *visitor) guessing(at int64) bool {
	if len(v.tries) < manyAccounts {
		return false
	}
	bad := 0
	for page, c := range v.tally(at) {
		for i := range v.tries { // a password that worked today is no guess
			x := &v.tries[i]
			if x.on == page && x.failed() && !x.maybe && at-x.at < seconds(hour) && len(x.accounts) > 0 && slices.ContainsFunc(v.wins, func(w try) bool { return w.on == page && w.secret == x.secret }) {
				c.fails--
			}
		}
		if c.fails > 3*(c.good+len(c.unsure)) {
			bad += min(len(c.bad), c.fails)
		}
	}
	return bad >= manyAccounts
}

// doubtful reports whether that may be so. Then they have to take turns, which a
// few people hardly notice. Successes only count as far as there are people for
// them.
func (v *visitor) doubtful(people int, at int64) bool {
	if len(v.tries) < manyAccounts {
		return false
	}
	bad, unsure, plausible := 0, 0, 2*(manyFailures+people)
	for _, c := range v.tally(at) {
		if c.fails > 3*min(c.good+len(c.unsure), plausible) {
			bad += len(c.bad)
		}
		unsure += len(c.unsure) + c.good - c.sure
	}
	return bad >= manyAccounts || unsure > plausible
}

func (v *visitor) add(x try) {
	if len(v.tries) >= maxTries { // what may not be a sign-in at all mustn't push out what is
		i := max(0, slices.IndexFunc(v.tries, func(x try) bool { return x.idle }))
		if x.idle && !v.tries[i].idle {
			return
		}
		v.tries = slices.Delete(v.tries, i, i+1)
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
		return x.on == p.id && slices.Equal(x.accounts, t.accounts)
	}
	// An account has one password. If another one worked today, this may be a new
	// one, or neither says anything.
	forgive := sure && (len(t.accounts) == 0 || !slices.ContainsFunc(v.wins, same))
	v.tries = slices.DeleteFunc(v.tries, func(x try) bool {
		gone := x.on == p.id && (x.secret == t.secret || forgive && (same(x) || len(x.accounts) == 0))
		if gone && x.failed() {
			v.failed = max(0, v.failed-1)
		}
		return gone
	})
	if len(t.accounts) > 0 {
		v.wins = slices.DeleteFunc(v.wins, func(x try) bool { return same(x) && (sure || !x.sure) })
	}
	if len(v.wins) >= maxWins {
		v.wins = slices.Delete(v.wins, 0, 1)
	}
	v.wins = append(v.wins, try{accounts: t.accounts, secret: t.secret, at: at, first: at, on: p.id, made: Worked, sure: sure})
	return true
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
	v.flying = slices.DeleteFunc(v.flying, func(f flight) bool { return at-f.at >= 120 })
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
		p = &page{id: l.number()}
		l.pages[name] = p
	}
	p.seen = at
	return p
}

func (l *Logins) number() uint32 { l.numbered++; return l.numbered }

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
	Peaks  []int    `json:"peaks,omitempty"`
	Fields []string `json:"fields,omitempty"` // that name the account, perhaps
}

func (p *page) save() saved {
	s := saved{Peaks: slices.Clone(p.peaks)}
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
		return slices.Equal(a.Peaks, b.Peaks) && slices.Equal(a.Fields, b.Fields)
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
			p := &page{id: l.number(), known: true, peaks: x.Peaks[max(0, len(x.Peaks)-peakDays):], wins: 1, used: map[string]int{}}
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
