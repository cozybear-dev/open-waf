package sim

import (
	"net/http"
	"slices"
	"testing"

	"openwaf/internal/backstop"
	"openwaf/internal/request"
)

func TestRememberedVerdictsAreTheSame(t *testing.T) {
	fresh, err := backstop.New()
	if err != nil {
		t.Fatal(err)
	}
	m := remember(fresh)
	none := func(int) bool { return false }
	for _, target := range []string{"/a?x=1", "/a?x=1'%20or%201=1--", "/a?x=%3Cscript%3Ealert(1)%3C/script%3E"} {
		r, _ := http.NewRequest("GET", "http://x"+target, nil)
		in := request.Parse(r, 1<<20)
		want := fresh.Check(r, in, "192.0.2.1", none)
		for range 2 {
			if got := m.Check(r, in, "192.0.2.2", none); !slices.Equal(got.Rules, want.Rules) || got.Points != want.Points {
				t.Errorf("%s: %v, want %v", target, got, want)
			}
		}
		if len(want.Rules) == 0 {
			continue
		}
		skip := func(id int) bool { return id == want.Rules[0] }
		if got := m.Check(r, in, "192.0.2.2", skip); slices.Contains(got.Rules, want.Rules[0]) {
			t.Errorf("%s: remembers rule %d, which no longer counts here", target, want.Rules[0])
		}
		if got := m.Check(r, in, "192.0.2.2", none); !slices.Equal(got.Rules, want.Rules) {
			t.Errorf("%s: forgot %v", target, want.Rules)
		}
	}
}
