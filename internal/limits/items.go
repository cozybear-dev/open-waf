package limits

import (
	"maps"
	"strings"
	"sync"
	"time"

	"openwaf/internal/policy"
)

// Items are the different things behind one address: every order, profile or
// article. Someone who goes through all of them sends nothing odd, only a lot.

const (
	half         = 30 * time.Minute
	maxItems     = 11_000 // counted for one visitor on one page
	maxItemPages = 100    // for one visitor

	// Memory is counted in units of 16 bytes, more or less.
	maxUnits    = 6_000_000
	subjectCost = 25
	pageCost    = 40

	maxNewcomers = 100  // at one address, who make room for more
	maxRegulars  = 1000 // the same for regulars

	pause  = 10 * time.Second // offences closer together than this are one
	volume = 10               // but this many missing ones count again

	// RegularShare is how much further regulars may go than others.
	RegularShare = 4

	// Elsewhere goes before an address for what another website may have sent.
	Elsewhere = "x|"

	// Paused is how much further everyone may go while a limit is paused.
	Paused = 10
)

// Visitor is who opens something. Those with a cookie or a token are counted by
// themselves and, together with all others like them, by their address. The rest
// is only counted by address.
type Visitor struct {
	Key, Addr       string
	Regular, Cookie bool
	Token           bool // that is what they have, and not a cookie
	Alone           bool // has room of their own, and takes none from the others at the address
	Misses          bool // count what wasn't there, which mustn't push out what was
}

// group is where a visitor is counted together with others.
func (v Visitor) group() string {
	if v.Regular {
		return v.apart() + "r|" + v.Addr
	}
	return v.apart() + v.Addr
}

// self is where a visitor is counted alone.
func (v Visitor) self() string {
	if v.Cookie {
		return v.apart() + v.Key
	}
	return v.apart() + "1|" + v.Key
}

func (v Visitor) apart() string {
	if v.Misses {
		return "m|"
	}
	return ""
}

// Count is how many different items a visitor has opened on a page within the
// last hour or half hour, and all others like them at the same address.
type Count struct {
	Own, All int
	People   int           // with a cookie among those
	New      bool          // the visitor hadn't opened this one
	Wait     time.Duration // until some of it is forgotten
}

type opened struct {
	at, used  int64
	cur, prev map[uint64]struct{}
	old       int // of prev that aren't in cur
}

type subject struct {
	at      int64
	pages   map[string]*opened
	people  *opened   // the cookies that came back
	offence time.Time // the last one that counted
	since   int       // offences after that
}

type Items struct {
	mu    sync.Mutex
	who   map[string]*subject
	units int
	most  int   // size of who at its largest since it was made
	turn  int64 // counts what is added, to know what was used last
}

func NewItems() *Items { return &Items{who: map[string]*subject{}} }

func (o *opened) has(item uint64) bool {
	if _, ok := o.cur[item]; ok {
		return true
	}
	_, ok := o.prev[item]
	return ok
}

func (o *opened) count() int { return len(o.cur) + o.old }

func (s *Items) roll(o *opened, at int64) {
	switch {
	case at <= o.at: // a request that took long tells of an earlier time
		return
	case at == o.at+1:
		s.units -= len(o.prev)
		o.prev, o.old = o.cur, len(o.cur)
	default:
		s.units -= len(o.prev) + len(o.cur)
		o.prev, o.old = nil, 0
	}
	o.at, o.cur = at, map[uint64]struct{}{}
}

func (s *Items) find(who, page string, at int64) *opened {
	x := s.who[who]
	if x == nil || x.pages[page] == nil {
		return nil
	}
	s.roll(x.pages[page], at)
	return x.pages[page]
}

func (s *Items) subject(who string, at int64) *subject {
	x := s.who[who]
	if x == nil {
		x = &subject{pages: map[string]*opened{}}
		s.who[who] = x
		s.units += subjectCost
		s.most = max(s.most, len(s.who))
	}
	x.at = at
	return x
}

func cost(page string) int { return pageCost + len(page)/16 }

func (s *Items) add(who, page string, item uint64, at int64) {
	x := s.subject(who, at)
	o := x.pages[page]
	if o == nil {
		if len(x.pages) >= maxItemPages {
			// The page of which they opened the least goes, or the one that nobody
			// used for longest. Otherwise a hundred others would hide what they do.
			least := ""
			for name, o := range x.pages {
				if s.roll(o, at); least == "" || o.count() < x.pages[least].count() || o.count() == x.pages[least].count() && o.used < x.pages[least].used {
					least = name
				}
			}
			old := x.pages[least]
			s.units -= len(old.cur) + len(old.prev) + cost(least)
			delete(x.pages, least)
		}
		o = &opened{at: at, cur: map[uint64]struct{}{}}
		x.pages[page] = o
		s.units += cost(page)
	}
	s.turn++
	o.used = s.turn
	s.count(o, item, at)
}

func (s *Items) count(o *opened, item uint64, at int64) {
	s.roll(o, at)
	if _, ok := o.cur[item]; !ok && o.count() < maxItems {
		if _, before := o.prev[item]; before {
			o.old--
		}
		o.cur[item] = struct{}{}
		s.units++
	}
}

func (s *Items) remove(who, page string, item uint64, at int64) {
	o := s.find(who, page, at)
	if o == nil {
		return
	}
	if _, ok := o.cur[item]; ok {
		delete(o.cur, item)
		s.units--
		if _, before := o.prev[item]; before {
			o.old++
		}
	}
}

// People is how many people have shown up at an address lately.
func (s *Items) People(v Visitor, now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.who[v.group()]
	if x == nil || x.people == nil {
		return 0
	}
	s.roll(x.people, now.UnixNano()/int64(half))
	return x.people.count()
}

// Came notes a visitor who came back with their cookie, whatever for, or whose
// token was accepted. That shows how many people there are at an address.
func (s *Items) Came(v Visitor, now time.Time) {
	if !v.Cookie {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at := now.UnixNano() / int64(half)
	x := s.subject(v.group(), at)
	if x.people == nil {
		x.people = &opened{at: at, cur: map[uint64]struct{}{}}
	}
	most := maxNewcomers
	if v.Regular {
		most = maxRegulars
	}
	var h uint64
	for _, b := range []byte(v.Key) { // it is a hash already
		h = h*1099511628211 + uint64(b)
	}
	if s.roll(x.people, at); x.people.has(h) || x.people.count() < most {
		s.count(x.people, h, at)
	}
}

func (s *Items) look(v Visitor, page string, item uint64, now time.Time) (c Count) {
	at := now.UnixNano() / int64(half)
	left := time.Duration(int64(half) - now.UnixNano()%int64(half))
	one := func(who string) (int, bool) {
		o := s.find(who, page, at)
		if o == nil {
			return 1, true
		}
		if o.old == 0 {
			c.Wait = max(c.Wait, left+half)
		} else {
			c.Wait = max(c.Wait, left)
		}
		if o.has(item) {
			return o.count(), false
		}
		return o.count() + 1, true
	}
	if v.Alone {
		c.Own, c.New = one(v.self())
		return c
	}
	c.All, c.New = one(v.group())
	if v.Cookie {
		c.Own, c.New = one(v.self())
	}
	v.Misses = false
	if x := s.who[v.group()]; x != nil && x.people != nil {
		s.roll(x.people, at)
		c.People = x.people.count()
	}
	return c
}

// Look says how a visitor would stand after opening an item.
func (s *Items) Look(v Visitor, page string, item uint64, now time.Time) Count {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.look(v, page, item, now)
}

// Take counts an item for a visitor, unless it is new to them and over the limit.
// Both happen at once, so sending many requests at the same time gains nothing.
func (s *Items) Take(v Visitor, page string, item uint64, now time.Time, over func(Count) bool) (c Count, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c = s.look(v, page, item, now)
	if c.New && over(c) {
		return c, false
	}
	s.put(v, page, item, now)
	return c, true
}

// Add notes that a visitor has opened an item.
func (s *Items) Add(v Visitor, page string, item uint64, now time.Time) Count {
	c, _ := s.Take(v, page, item, now, func(Count) bool { return false })
	return c
}

func (s *Items) put(v Visitor, page string, item uint64, now time.Time) {
	at := now.UnixNano() / int64(half)
	defer s.tidy(at)
	if v.Alone {
		s.add(v.self(), page, item, at)
		return
	}
	s.add(v.group(), page, item, at)
	if v.Cookie {
		s.add(v.self(), page, item, at)
	}
}

// Drop takes back an item that the app didn't show after all.
func (s *Items) Drop(v Visitor, page string, item uint64, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	at := now.UnixNano() / int64(half)
	s.remove(v.group(), page, item, at)
	if v.Cookie || v.Alone {
		s.remove(v.self(), page, item, at)
	}
}

// Offence notes that a visitor went over a limit. It reports whether that counts
// this time, and how many different things were refused to all at the address.
// Asking for the same again doesn't count, and a page that asks for forty things
// at once does so once.
func (s *Items) Offence(v Visitor, page string, item uint64, now time.Time) (counts bool, refused int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	at := now.UnixNano() / int64(half)
	name := "\x00over " + page
	if o := s.find(v.group(), name, at); o != nil && o.has(item) {
		return false, o.count()
	}
	s.add(v.group(), name, item, at)
	refused = s.find(v.group(), name, at).count()
	x := s.subject(v.group(), at)
	if v.Cookie {
		x = s.subject(v.Key, at)
	}
	x.since++
	if now.Sub(x.offence) < pause && !(page == policy.Missing && x.since >= volume) {
		return false, refused
	}
	x.offence, x.since = now, 0
	return true, refused
}

// tidy drops a few who are gone, and if memory is full, whoever was there least
// recently out of a few.
func (s *Items) tidy(at int64) {
	n, oldest, name := 0, int64(0), ""
	for who, x := range s.who {
		if x.at < at-1 {
			s.drop(who)
		} else if name == "" || x.at < oldest {
			oldest, name = x.at, who
		}
		if n++; n >= 3 {
			break
		}
	}
	if s.units > maxUnits && name != "" {
		s.drop(name)
	}
	// Looking for the few that are left in a map that was large takes long.
	if s.most > 1000 && len(s.who) < s.most/4 {
		fresh := make(map[string]*subject, len(s.who))
		maps.Copy(fresh, s.who)
		s.who, s.most = fresh, len(fresh)
	}
}

func (s *Items) drop(who string) {
	for name, o := range s.who[who].pages {
		s.units -= len(o.cur) + len(o.prev) + cost(name)
	}
	if o := s.who[who].people; o != nil {
		s.units -= len(o.cur) + len(o.prev)
	}
	s.units -= subjectCost
	delete(s.who, who)
}

// Verdict is what to make of a count.
type Verdict int

const (
	Fine      Verdict = iota
	OneTooFar         // this visitor has opened too much
	AllTooFar         // all at the address together have
)

// Room is what the tuner has set apart for a visitor.
func Room(l policy.Items, v Visitor) int {
	if v.Token { // programs change those all the time
		return l.Own[v.Addr]
	}
	return l.Own[v.Key]
}

// Over reports whether that is more than normal.
func Over(l policy.Items, v Visitor, c Count) Verdict {
	most := l.Max
	if v.Regular {
		most = RegularShare * l.Max
	}
	if (v.Cookie || v.Alone) && c.Own > max(most, Room(l, v)) {
		return OneTooFar
	}
	if v.Alone {
		return Fine
	}
	// All at an address count together too, or an attacker would throw away the
	// cookie each time, or keep a stock of old ones. Each person who comes back
	// makes room for what one normally opens and more: this may be a school, an
	// office or a mobile network.
	room := c.People * max(int(3*l.Mean), l.Max/2)
	if v.Regular {
		room = c.People * l.Max
	}
	if c.All > max(most+room, l.Own[strings.TrimPrefix(v.Addr, Elsewhere)]) {
		return AllTooFar
	}
	return Fine
}

// Blame is the stage up to which going on counts. One visitor can be sure of
// what they do. An address may be many people, and it takes a lot before it is
// clear that it isn't.
func Blame(l policy.Items, page string, v Visitor, c Count, how Verdict, refused int) int {
	flood := 10 * l.Max
	if page == policy.Missing {
		flood = 5 * l.Max
	}
	switch {
	case v.Regular:
		return 1
	case how == OneTooFar:
		return 4
	case c.People < 10 && refused >= flood:
		return 4
	}
	return 1
}
