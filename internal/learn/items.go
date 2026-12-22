package learn

import (
	"maps"
	"slices"
	"strings"
	"time"

	"openwaf/internal/events"
	"openwaf/internal/policy"
)

const (
	maxItemPages = 1000
	heavyUse     = 20   // more in an hour is noted for each day
	maxHeavy     = 2000 // visitors for whom it is, by page
)

// items is how many different things visitors opened on a page, at most, within
// about an hour.
type items struct {
	Own map[int]int    `json:"o"`           // by client
	All map[string]int `json:"a,omitempty"` // by address: newcomers and those without cookies together
}

func (d *digest) opened(e *events.Event, ci int) {
	if e.Items == nil || e.Items.N < 1 || e.Stage > 1 {
		return
	}
	it := d.Items[e.Items.Page]
	if it == nil {
		if len(d.Items) >= maxItemPages {
			for name, x := range d.Items { // one stranger's invention, perhaps
				if len(x.Own) == 1 {
					delete(d.Items, name)
					break
				}
			}
			if len(d.Items) >= maxItemPages {
				return
			}
		}
		it = &items{Own: map[int]int{}, All: map[string]int{}}
		d.Items[e.Items.Page] = it
	}
	it.Own[ci] = max(it.Own[ci], e.Items.N)
	all := e.Items.All
	if e.Client == e.Addr {
		all = e.Items.N
	}
	if all >= heavyUse {
		it.All[e.Addr] = max(it.All[e.Addr], all)
	}
}

// Use is how much of a page visitors go through in an hour.
type Use struct {
	Who   Support
	most  map[uint64]int // by network
	sum   int
	n     int
	Heavy map[string]map[time.Time]int // by client or address and day: regulars, and addresses of several
}

// Normal is what visitors open in their busiest hour, leaving out the networks
// that open most: a quarter of all, but fewer than it takes to make anything else
// normal. It returns 0 if there are too few networks to tell.
func (u *Use) Normal(need int) int {
	if len(u.most) < need {
		return 0
	}
	all := slices.Sorted(maps.Values(u.most))
	return all[len(all)-1-min(need-1, len(all)/4)]
}

// Pool takes several pages together, each visitor with the page they use most.
func (w *Window) Pool(pages []string) *Use {
	all := &Use{most: map[uint64]int{}}
	for _, page := range pages {
		u := w.Items[page]
		for net, ids := range u.Who.nets {
			for _, id := range ids {
				if p := w.people[id]; p != nil && p.Net == net {
					all.Who.add(p, u.Who.first, u.Who.last)
				}
			}
		}
		for net, n := range u.most {
			all.most[net] = max(all.most[net], n)
		}
		all.sum, all.n = all.sum+u.sum, all.n+u.n
	}
	return all
}

// Mean is what an ordinary visitor opens.
func (u *Use) Mean() float64 {
	if u.n == 0 {
		return 0
	}
	return float64(u.sum) / float64(u.n)
}

// Days is how long there has been evidence.
func (u *Use) Days() float64 { return u.Who.last.Sub(u.Who.first).Hours() / 24 }

func (w *Window) use(d *digest, people []*Person, loose policy.Collapser, teaches bool) {
	for page, it := range d.Items {
		if page != policy.Missing {
			page = loose.Apply(page)
		}
		u := w.Items[page]
		if u == nil {
			u = &Use{most: map[uint64]int{}, Heavy: map[string]map[time.Time]int{}}
			w.Items[page] = u
		}
		heavy := func(key string, n int) {
			day := d.Start.Truncate(24 * time.Hour)
			if u.Heavy[key] == nil {
				if len(u.Heavy) >= maxHeavy {
					return
				}
				u.Heavy[key] = map[time.Time]int{}
			}
			u.Heavy[key][day] = max(u.Heavy[key][day], n)
		}
		for ci, n := range it.Own {
			p := people[ci]
			if p == nil || !p.Clean() {
				continue
			}
			if n >= heavyUse && p.Est {
				heavy(d.Clients[ci].Key, n)
			}
			if !teaches {
				continue
			}
			u.Who.add(p, d.Start, d.Start.Add(Period))
			if old, known := u.most[p.Net]; known || len(u.most) < maxNetworks {
				u.most[p.Net] = max(old, n)
			}
			if strings.HasPrefix(d.Clients[ci].Key, "c_") { // an address may be many people
				u.sum += n
				u.n++
			}
		}
		for addr, n := range it.All {
			if w.regularsAt[id(addr)] >= fewRegulars {
				heavy(addr, n)
			}
		}
	}
}
