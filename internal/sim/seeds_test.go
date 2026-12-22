package sim

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"testing"
)

// TestManySeeds shows whether the figures of TestLearnsAShop depend on luck. It
// takes a while, so it only runs when OPENWAF_SEEDS says how many.
func TestManySeeds(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("OPENWAF_SEEDS"))
	if n == 0 {
		t.Skip("set OPENWAF_SEEDS")
	}
	for seed := range n {
		t.Run(fmt.Sprint(seed+1), func(t *testing.T) {
			rng := rand.New(rand.NewPCG(uint64(seed), 1))
			c := newTown(t, 60+rng.IntN(120)) // the size of the shop's public differs too
			c.seed = uint64(seed + 1)
			c.live(9)
			early := c.codes[403] + c.codes[429]
			c.codes = map[int]int{}
			c.live(2)
			var out struct{ Seed, Regulars, Early, Refused, Sent, Attacks, Stopped int }
			out.Seed, out.Regulars, out.Early, out.Refused = seed+1, len(c.regulars), early, c.codes[403]+c.codes[429]
			for _, k := range c.codes {
				out.Sent += k
			}
			for _, send := range constrained {
				for _, p := range payloads {
					out.Attacks++
					if code := send(c.Visitor(fmt.Sprintf("198.51.%d.%d", out.Attacks/250, out.Attacks%250+1), false), p); code == 403 || code == 400 {
						out.Stopped++
					}
				}
			}
			b, _ := json.Marshal(out)
			t.Logf("RESULT %s", b)
			if out.Refused*1000 > out.Sent || out.Stopped*100 < 95*out.Attacks {
				t.Errorf("below the goals%s", c.rules())
			}
		})
	}
}
