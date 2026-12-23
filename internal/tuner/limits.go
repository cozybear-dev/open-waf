package tuner

import (
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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
	maxRoom      = 40 // times the limit, for someone who keeps going over it
)

// limit is how much visitors may open on a page.
type limit struct {
	policy.Items
	At      time.Time            `json:"at"`               // when it last changed
	Relearn time.Time            `json:"relearn,omitzero"` // the app has changed: a new one comes then, and until then it is wide, or gone if Max is 0
	Hold    time.Time            `json:"hold,omitzero"`    // the operator went back to this one; hands off until then
	Fixed   bool                 `json:"fixed,omitempty"`  // the operator has set it
	RoomAt  map[string]time.Time `json:"room_at,omitempty"`
}

// limits returns those in force.
func (t *Tuner) limits() map[string]policy.Items {
	other := t.st.Items[policy.Other]
	out := map[string]policy.Items{}
	for page, l := range t.st.Items {
		x := l.Items
		x.Own = maps.Clone(l.Own)
		if x.Max == 0 && t.now().Before(l.Relearn) {
			x.Max = policy.NoLimit
		}
		if x.Max == 0 || (x.Max == policy.NoLimit && (other == nil || other.Max == 0 || page == policy.Other || page == policy.Missing)) {
			continue // the same as nothing at all
		}
		out[page] = x
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func equal(a, b policy.Items) bool { return a.Max == b.Max && maps.Equal(a.Own, b.Own) }

// editedLimits takes over what the operator has changed in the policy file, which
// is what differs from the copy in the history. They may have raised the version
// too, and then it is the copy before that.
func (t *Tuner) editedLimits() {
	ours := t.policy.Items
	last := 0
	files, _ := os.ReadDir(filepath.Dir(t.historyPath(0)))
	for _, f := range files {
		if v, err := strconv.Atoi(strings.TrimSuffix(f.Name(), ".json")); err == nil && v <= t.policy.Version {
			last = max(last, v)
		}
	}
	if s := policy.NewStore(t.historyPath(last)); last > 0 && s.Reload() == nil {
		ours = s.Current().Items
	}
	for page := range ours {
		if _, ok := t.policy.Items[page]; !ok {
			t.dropLimit(page)
		}
	}
	for page, x := range t.policy.Items {
		if was, ok := ours[page]; !ok || !equal(was, x) {
			t.setLimit(page, &limit{Items: x, Fixed: true})
		} else if t.st.Items[page] == nil { // our memory is behind, or gone
			t.setLimit(page, &limit{Items: x})
		}
	}
	for _, page := range t.st.fixed {
		if l := t.st.Items[page]; l != nil && l.Max > 0 {
			l.Fixed = true
		}
	}
}

// takeLimits goes back to the limits of an earlier policy, for two weeks at
// least.
func (t *Tuner) takeLimits(p *policy.Policy) {
	for page := range t.limits() {
		if _, ok := p.Items[page]; !ok {
			t.dropLimit(page)
		}
	}
	for page, x := range p.Items {
		t.setLimit(page, &limit{Items: x, Hold: t.now().Add(handsOff)})
	}
}

func (t *Tuner) setLimit(page string, l *limit) {
	l.At = t.now()
	if old := t.st.Items[page]; old != nil {
		l.Rev = max(l.Rev, old.Rev)
	}
	l.Rev++ // or the proxy would still have it paused
	t.st.Items[page] = l
}

func (t *Tuner) dropLimit(page string) {
	t.setLimit(page, &limit{Relearn: t.now().Add(handsOff)})
}

// limitItems works out how much visitors may open.
func (t *Tuner) limitItems(w *learn.Window, now time.Time) {
	for _, page := range sortedKeys(w.Items) {
		if u := w.Items[page]; u.Who.Enough(w.Need) && u.Days() >= itemDays && u.Normal(w.Need) > 0 {
			t.limitPage(page, u, w.Need, now)
		}
	}
	for page, l := range t.st.Items {
		if w.Items[page] == nil && !l.Fixed && !now.Before(l.Relearn) && !now.Before(l.Hold) {
			delete(t.st.Items, page) // nobody has been there in a month
		}
	}
}

func (t *Tuner) limitPage(page string, u *learn.Use, need int, now time.Time) {
	l := t.st.Items[page]
	if l == nil {
		l = &limit{}
	}
	if now.Before(l.Relearn) || now.Before(l.Hold) || l.Fixed {
		return
	}
	afresh := l.Max == 0 || !l.Relearn.IsZero()
	l.Relearn = time.Time{}
	least, name := leastItems, page
	switch page {
	case policy.Missing:
		least, name = leastMissing, "addresses that aren't there"
	case policy.Other:
		name = "pages that few people use"
	}
	normal := u.Normal(need)
	want := max(least, itemMargin*normal)
	since := now.Sub(l.At)
	was := l.Max
	switch {
	case afresh:
		l.Max = want
	case l.Max == policy.NoLimit:
		if want < mostItems/2 && since > 7*day {
			l.Max = want
		}
	// Not too fast, or patient attackers could raise it a bit more every hour.
	case 4*want > 5*l.Max && since > itemDays*day, 5*want < 3*l.Max && since > 7*day:
		l.Max = min(want, 2*l.Max)
	}
	if l.Max > mostItems {
		l.Max = policy.NoLimit
	}
	if l.Max != was {
		l.At = now
		l.Rev++
		if l.Max == policy.NoLimit {
			l.Own, l.RoomAt = nil, nil
			t.note("", "no limit on how many different ones visitors open of "+name, fmt.Sprintf("%d in an hour is normal", normal))
		} else {
			t.note("", fmt.Sprintf("visitors can open %d different ones of %s in an hour", l.Max, name), fmt.Sprintf("hardly anyone opens more than %d", normal))
		}
	}
	if mean := math.Round(10*u.Mean()) / 10; l.Mean == 0 || math.Abs(mean-l.Mean) > l.Mean/2 {
		l.Mean = mean
	}
	if l.Max != policy.NoLimit {
		t.roomFor(u, l, name, now)
	}
	t.st.Items[page] = l
}

// roomFor gives more room to those who have gone over a limit on two days: a
// regular whose work it is, or an address that many people share.
func (t *Tuner) roomFor(u *learn.Use, l *limit, name string, now time.Time) {
	for _, who := range sortedKeys(u.Heavy) {
		most := l.Max
		if strings.HasPrefix(who, "c_") {
			most = counting.RegularShare * l.Max
		}
		most = max(most, l.Own[who])
		days, n := 0, 0
		for at, x := range u.Heavy[who] {
			if x > most && at.After(l.RoomAt[who]) {
				days++
				n = max(n, x)
			}
		}
		if days < 2 || (l.Own[who] == 0 && len(l.Own) >= maxOwnLimits) {
			continue
		}
		if l.Own == nil {
			l.Own = map[string]int{}
		}
		if l.RoomAt == nil {
			l.RoomAt = map[string]time.Time{}
		}
		room := 2 * n
		if now.Sub(l.At) > day { // what they did before there was a limit is what they need; after that, we can't be sure
			room = max(l.Own[who], min(room, maxRoom*l.Max))
		}
		l.RoomAt[who] = now
		if room == l.Own[who] {
			continue
		}
		l.Own[who] = room
		t.note("", fmt.Sprintf("%s can open %d different ones of %s in an hour", who, room, name), "it went over the limit on several days without doing anything else wrong")
	}
	for _, who := range slices.Collect(maps.Keys(l.Own)) {
		if u.Heavy[who] == nil {
			delete(l.Own, who) // not seen in a month
			delete(l.RoomAt, who)
		}
	}
}

// relearn drops a limit that held up many regulars at once: the app has changed.
func (t *Tuner) relearn(page string, rev int, now time.Time) {
	l := t.st.Items[page]
	if l == nil || l.Max == 0 || l.Rev != rev || l.Fixed {
		return
	}
	l.Max, l.Rev, l.At, l.Relearn = min(policy.NoLimit, l.Max*counting.Paused), l.Rev+1, now, now.Add(itemDays*day)
	t.note("", "learning anew how many different ones visitors open of "+page, "many regular visitors went over the limit at once, so the app has probably changed")
}
