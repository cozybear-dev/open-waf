package tuner

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"openwaf/internal/learn"
	counting "openwaf/internal/limits"
	"openwaf/internal/policy"
)

const (
	leastItems   = 25 // nobody has to wait below this many in an hour
	leastMissing = 20
	mostItems    = 2500 // beyond this a page isn't limited: what is normal there says little
	itemMargin   = 5
	itemDays     = 3 // of evidence before there is a limit, and between raising it
	maxOwnLimits = 200
)

// limit is how much visitors may open on a page.
type limit struct {
	policy.Items
	Shared  bool      `json:"shared,omitempty"` // it goes by the limit for policy.Other
	At      time.Time `json:"at"`               // when it last changed
	Relearn time.Time `json:"relearn,omitzero"` // no limit until then
}

// limits returns those in force.
func (t *Tuner) limits() map[string]policy.Items {
	other := 0
	if l := t.st.Items[policy.Other]; l != nil {
		other = l.Max
	}
	out := map[string]policy.Items{}
	for page, l := range t.st.Items {
		x := l.Items
		x.Own = maps.Clone(l.Own)
		switch {
		case l.Shared:
			x.Max = other
		case t.now().Before(l.Relearn):
			x = policy.Items{Max: policy.NoLimit, Rev: l.Rev}
		}
		if x.Max == 0 || (x.Max == policy.NoLimit && (other == 0 || page == policy.Other || page == policy.Missing)) {
			continue // the same as nothing at all
		}
		out[page] = x
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// takeLimits goes by the limits of a policy, which the operator may have
// changed. What isn't there any more stays away for two weeks.
func (t *Tuner) takeLimits(p *policy.Policy) {
	had := t.limits()
	for page := range had {
		if _, ok := p.Items[page]; !ok {
			l := t.st.Items[page]
			l.Max, l.Own, l.Shared, l.Relearn = 0, nil, false, t.now().Add(handsOff)
		}
	}
	for page, x := range p.Items {
		l := t.st.Items[page]
		if l == nil {
			l = &limit{At: t.now()}
			t.st.Items[page] = l
		} else if was, ok := had[page]; ok && was.Max == x.Max && maps.Equal(was.Own, x.Own) {
			continue
		}
		l.Items, l.Shared, l.Relearn = x, false, time.Time{}
	}
}

// limitItems works out how much visitors may open.
func (t *Tuner) limitItems(w *learn.Window, now time.Time) {
	var all, rare []string
	enough := func(u *learn.Use) bool { return u.Who.Enough(w.Need) && u.Days() >= itemDays }
	for _, page := range sortedKeys(w.Items) {
		if page != policy.Missing {
			all = append(all, page)
			if u := w.Items[page]; u.Normal(w.Need) == 0 || !enough(u) {
				rare = append(rare, page)
				continue
			}
		} else if !enough(w.Items[page]) {
			continue
		}
		t.limitPage(page, w.Items[page], w.Need, now)
	}
	// What is normal on the pages that few people use shows on all of those
	// together, once enough is known about the site as a whole.
	if whole := w.Pool(all); enough(whole) && whole.Normal(w.Need) > 0 {
		t.limitPage(policy.Other, w.Pool(rare), w.Need, now)
	}
	other := t.st.Items[policy.Other]
	for _, page := range rare {
		l := t.st.Items[page]
		if l == nil {
			l = &limit{Items: policy.Items{Rev: 1}, Shared: true}
		}
		if !l.Shared || other == nil || other.Max == 0 {
			continue // it had a limit of its own, which stays
		}
		l.Max, l.Mean = other.Max, other.Mean
		if t.roomFor(w.Items[page], l, page); len(l.Own) > 0 {
			t.st.Items[page] = l
		} else {
			delete(t.st.Items, page)
		}
	}
	for page := range t.st.Items {
		if w.Items[page] == nil && page != policy.Other {
			delete(t.st.Items, page) // nobody has been there in a month
		}
	}
}

func (t *Tuner) limitPage(page string, u *learn.Use, need int, now time.Time) {
	l := t.st.Items[page]
	if l == nil || l.Shared {
		l = &limit{}
	}
	if now.Before(l.Relearn) {
		return
	}
	least, name := leastItems, page
	switch page {
	case policy.Missing:
		least, name = leastMissing, "addresses that aren't there"
	case policy.Other:
		name = "any page that few people use"
	}
	normal := u.Normal(need)
	want := max(least, itemMargin*normal)
	if want > mostItems {
		want = policy.NoLimit
	}
	since := now.Sub(l.At)
	was := l.Max
	switch {
	case l.Max == 0, want == policy.NoLimit, l.Max == policy.NoLimit && want < mostItems/2:
		l.Max = want
	// Not too fast, or patient attackers could raise it a bit more every hour.
	case 4*want > 5*l.Max && since > itemDays*day, 5*want < 3*l.Max && since > 7*day && l.Max != policy.NoLimit:
		l.Max = min(want, 2*l.Max)
	}
	if l.Max != was {
		l.At = now
		l.Rev++
		if l.Max == policy.NoLimit {
			l.Own = nil
			t.note("", "no limit on how many different ones visitors open of "+name, fmt.Sprintf("%d in an hour is normal", normal))
		} else {
			t.note("", fmt.Sprintf("visitors can open %d different ones of %s in an hour", l.Max, name), fmt.Sprintf("hardly anyone opens more than %d", normal))
		}
	}
	if mean := math.Round(10*u.Mean()) / 10; l.Mean == 0 || math.Abs(mean-l.Mean) > l.Mean/2 {
		l.Mean = mean
	}
	if l.Max != policy.NoLimit {
		t.roomFor(u, l, name)
	}
	t.st.Items[page] = l
}

// roomFor gives more room to those who have gone over a limit on several days:
// a regular whose work it is, or an address that many people share.
func (t *Tuner) roomFor(u *learn.Use, l *limit, name string) {
	for _, who := range sortedKeys(u.Heavy) {
		most := l.Max
		if strings.HasPrefix(who, "c_") {
			most = counting.RegularShare * l.Max
		}
		most = max(most, l.Own[who])
		days, n := 0, 0
		for _, x := range u.Heavy[who] {
			if x > most {
				days++
			}
			n = max(n, x)
		}
		if days < 2 || (l.Own[who] == 0 && len(l.Own) >= maxOwnLimits) {
			continue
		}
		if l.Own == nil {
			l.Own = map[string]int{}
		}
		l.Own[who] = 2 * n
		t.note("", fmt.Sprintf("%s can open %d different ones of %s in an hour", who, 2*n, name), "it went over the limit on several days without doing anything else wrong")
	}
	for _, who := range slices.Collect(maps.Keys(l.Own)) {
		if u.Heavy[who] == nil {
			delete(l.Own, who) // not seen in a month
		}
	}
}

// relearn drops a limit that held up many regulars at once: the app has changed.
func (t *Tuner) relearn(page string, rev int, now time.Time) {
	l := t.st.Items[page]
	if l == nil {
		l = &limit{} // it fell under the limit for all pages that few people use
		t.st.Items[page] = l
	} else if l.Max == 0 || l.Rev != rev {
		return
	}
	l.Max, l.Own, l.Shared, l.Relearn = 0, nil, false, now.Add(itemDays*day)
	t.note("", "learning anew how many different ones visitors open of "+page, "many regular visitors went over the limit at once, so the app has probably changed")
}
