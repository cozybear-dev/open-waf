package limits

import (
	"sync"
	"time"

	"openwaf/internal/policy"
)

// Items are the different things behind one address: every order, profile or
// article. Someone who goes through all of them sends nothing odd, only a lot.

const (
	half         = 30 * time.Minute
	maxItems     = 11_000    // counted for one visitor on one page
	maxAll       = 3_000_000 // held in memory
	maxItemPages = 100       // for one visitor
	maxPeople    = 100       // newcomers at one address who make room for more

	// RegularShare is how much further regulars may go than others.
	RegularShare = 4
)

// Visitor is who opens something. Regulars and those with a cookie are counted
// by themselves. The rest, and newcomers with a cookie too, count together with
// everyone at their address.
type Visitor struct {
	Key, Addr       string
	Regular, Cookie bool
}

// Count is how many different items a visitor has opened on a page within the
// last hour or half hour, and everyone new at the same address together.
type Count struct {
	Own, All int
	People   int  // newcomers with a cookie among those
	New      bool // the visitor hadn't opened this one
}

type opened struct {
	at        int64
	cur, prev map[uint64]struct{}
	old       int // of prev that aren't in cur
}

type subject struct {
	at    int64
	pages map[string]*opened
}

type Items struct {
	mu  sync.Mutex
	who map[string]*subject
	all int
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
	switch at - o.at {
	case 0:
		return
	case 1:
		s.all -= len(o.prev)
		o.prev, o.old = o.cur, len(o.cur)
	default:
		s.all -= len(o.prev) + len(o.cur)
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

func (s *Items) add(who, page string, item uint64, at int64) *opened {
	x := s.who[who]
	if x == nil {
		x = &subject{pages: map[string]*opened{}}
		s.who[who] = x
	}
	x.at = at
	o := x.pages[page]
	if o == nil {
		if len(x.pages) >= maxItemPages {
			for name, old := range x.pages {
				s.all -= len(old.cur) + len(old.prev)
				delete(x.pages, name)
				break
			}
		}
		o = &opened{at: at, cur: map[uint64]struct{}{}}
		x.pages[page] = o
	}
	s.roll(o, at)
	if _, ok := o.cur[item]; !ok && o.count() < maxItems {
		if _, before := o.prev[item]; before {
			o.old--
		}
		o.cur[item] = struct{}{}
		s.all++
	}
	return o
}

// newcomers is where the cookies at an address are counted.
const newcomers = "\x00people"

// Look says how a visitor would stand after opening an item.
func (s *Items) Look(v Visitor, page string, item uint64, now time.Time) (c Count) {
	s.mu.Lock()
	defer s.mu.Unlock()
	at := now.UnixNano() / int64(half)
	one := func(who string) (int, bool) {
		o := s.find(who, page, at)
		if o == nil {
			return 1, true
		}
		if o.has(item) {
			return o.count(), false
		}
		return o.count() + 1, true
	}
	if v.Cookie {
		c.Own, c.New = one(v.Key)
	}
	if !v.Cookie || !v.Regular {
		all, isNew := one(v.Addr)
		c.All = all
		if !v.Cookie {
			c.New = isNew
		}
		if o := s.find(v.Addr, newcomers, at); o != nil {
			c.People = min(maxPeople, o.count())
		}
	}
	return c
}

// Add notes that a visitor has opened an item.
func (s *Items) Add(v Visitor, page string, item uint64, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	at := now.UnixNano() / int64(half)
	if v.Cookie {
		s.add(v.Key, page, item, at)
	}
	if !v.Cookie || !v.Regular {
		s.add(v.Addr, page, item, at)
		if v.Cookie {
			var h uint64
			for _, b := range []byte(v.Key) { // it is a hash already
				h = h*1099511628211 + uint64(b)
			}
			if o := s.find(v.Addr, newcomers, at); o == nil || o.count() < maxPeople {
				s.add(v.Addr, newcomers, h, at)
			}
		}
	}
	s.tidy(at)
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
	if s.all > maxAll && name != "" {
		s.drop(name)
	}
}

func (s *Items) drop(who string) {
	for _, o := range s.who[who].pages {
		s.all -= len(o.cur) + len(o.prev)
	}
	delete(s.who, who)
}

// Over reports whether that is more than normal, and the stage up to which going
// on counts against the visitor.
func Over(l policy.Items, v Visitor, c Count) (over bool, upTo int) {
	most, upTo := l.Max, 4
	if v.Regular {
		most, upTo = RegularShare*l.Max, 1
	}
	if v.Cookie {
		if c.Own > max(most, l.Own[v.Key]) {
			return true, upTo
		}
		if v.Regular {
			return false, 0
		}
	}
	// Everyone new at an address counts together, or an attacker would throw
	// away the cookie each time. The more people come back with theirs, the more
	// room there is: this may be an office or a mobile network.
	if c.All > max(most+int(3*l.Mean*float64(c.People)), l.Own[v.Addr]) {
		if c.People >= 10 {
			upTo = min(upTo, 2)
		}
		return true, upTo
	}
	return false, 0
}
