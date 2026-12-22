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
	At      time.Time `json:"at"`               // when it last changed
	Relearn time.Time `json:"relearn,omitzero"` // no limit until then
}

// limits returns those in force.
func (t *Tuner) limits() map[string]policy.Items {
	out := map[string]policy.Items{}
	for page, l := range t.st.Items {
		if l.Max > 0 {
			x := l.Items
			x.Own = maps.Clone(l.Own)
			out[page] = x
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// takeLimits goes by the limits of a policy, which the operator may have changed.
func (t *Tuner) takeLimits(p *policy.Policy) {
	for page, l := range t.st.Items {
		if _, ok := p.Items[page]; !ok && l.Max > 0 {
			l.Max, l.Own = 0, nil
			l.Relearn = t.now().Add(handsOff)
		}
	}
	for page, x := range p.Items {
		if l := t.st.Items[page]; l == nil {
			t.st.Items[page] = &limit{Items: x, At: t.now()}
		} else {
			l.Items = x
		}
	}
}

// limitItems works out how much visitors may open.
func (t *Tuner) limitItems(w *learn.Window, now time.Time) {
	for page := range t.st.Items {
		if w.Items[page] == nil {
			delete(t.st.Items, page) // nobody has been there in a month
		}
	}
	for _, page := range sortedKeys(w.Items) {
		u, l := w.Items[page], t.st.Items[page]
		if l == nil {
			l = &limit{}
		}
		normal := u.Normal(w.Need)
		if now.Before(l.Relearn) || normal == 0 || !u.Who.Enough(w.Need) || u.Days() < itemDays {
			continue
		}
		least, name := leastItems, page
		if page == policy.Missing {
			least, name = leastMissing, "addresses that aren't there"
		}
		want := max(least, itemMargin*normal)
		since := now.Sub(l.At)
		switch {
		case want > mostItems:
			if l.Max > 0 {
				t.note("", "no longer limiting how many different ones visitors open of "+name, fmt.Sprintf("%d in an hour is normal", normal))
			}
			l.Max, l.Own = 0, nil
		case l.Max == 0:
			l.Max, l.At = want, now
			l.Rev++
			t.note("", fmt.Sprintf("visitors can open %d different ones of %s in an hour", want, name), fmt.Sprintf("hardly anyone opens more than %d", normal))
		// Not too fast, or patient attackers could raise it a bit more every hour.
		case 4*want > 5*l.Max && since > itemDays*day, 5*want < 3*l.Max && since > 7*day:
			l.Max, l.At = min(want, 2*l.Max), now
			l.Rev++
			t.note("", fmt.Sprintf("visitors can open %d different ones of %s in an hour", l.Max, name), fmt.Sprintf("hardly anyone opens more than %d now", normal))
		}
		if l.Max == 0 {
			if t.st.Items[page] != nil || !l.At.IsZero() {
				t.st.Items[page] = l
			}
			continue
		}
		if mean := math.Round(10*u.Mean()) / 10; l.Mean == 0 || math.Abs(mean-l.Mean) > l.Mean/2 {
			l.Mean = mean
		}
		t.roomFor(u, l, name)
		t.st.Items[page] = l
	}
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
	if l == nil || l.Max == 0 || l.Rev != rev {
		return
	}
	l.Max, l.Own, l.Relearn = 0, nil, now.Add(itemDays*day)
	t.note("", "learning anew how many different ones visitors open of "+page, "many regular visitors went over the limit at once, so the app has probably changed")
}
