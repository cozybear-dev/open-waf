package sim

import (
	"fmt"
	"maps"
	"testing"

	"openwaf/internal/config"
)

// What watch mode shows must be what protect mode would do, so both have to
// learn the same from the same visitors, attackers included.
func TestWatchModeLearnsTheSame(t *testing.T) {
	var rules, refused [2]string
	t.Run("both", func(t *testing.T) {
		for i, mode := range []string{"protect", "watch"} {
			t.Run(mode, func(t *testing.T) {
				rules[i], refused[i] = learnUnderAttack(t, mode)
			})
		}
	})
	if rules[0] != rules[1] || refused[0] != refused[1] {
		t.Errorf("protecting: refused %s%s\n\nwatching: refused %s%s", refused[0], rules[0], refused[1], rules[1])
	}
}

func learnUnderAttack(t *testing.T, mode string) (rules, refused string) {
	c := newTown(t, 60, func(c *config.Config) { c.Mode = mode })
	attack := func(day int) map[int]int {
		codes := map[int]int{}
		for n, p := range payloads {
			codes[constrained["cart quantity"](c.Visitor(fmt.Sprintf("198.51.%d.%d", day, n%9), false), p)]++
		}
		return codes
	}
	for day := range 9 {
		c.live(1)
		attack(day)
	}
	codes := attack(10)
	if err := c.Step(day); err != nil {
		t.Fatal(err)
	}
	if mode == "watch" && !maps.Equal(codes, map[int]int{200: len(payloads)}) {
		t.Errorf("answers while watching: %v", codes)
	}
	if mode == "protect" && codes[403] < 25 {
		t.Errorf("answers while protecting: %v", codes)
	}
	r := c.Tuner.Status().Refused
	if r.Requests == 0 || r.Regulars != 0 {
		t.Errorf("refused %+v", r)
	}
	return c.rules(), fmt.Sprint(r)
}
