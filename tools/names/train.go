package main

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"hash/fnv"
	"math"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"

	"openwaf/internal/names"
)

const bits = 15

// Found by trying, on the providers set apart for that.
var (
	epochs = setting("EPOCHS", 4)
	rate   = float32(setting("RATE", 0.05))
	decay  = float32(setting("DECAY", 1e-2))
	common = setting("COMMON", 3)         // providers that have to use a word before it is known
	calm   = float32(setting("CALM", 10)) // how much has to be seen of a part before it counts in full
	drop   = setting("DROP", 0.3)         // share of the parts left out each time, so that no single one is relied on
	most   = setting("MOST", 1500)        // what one provider can weigh
	doubt  = setting("DOUBT", 0.25)       // what text without further word counts as
)

func setting(name string, usual float64) float64 {
	if v, err := strconv.ParseFloat(os.Getenv(name), 64); err == nil {
		return v
	}
	return usual
}

type example struct {
	provider string
	field    string
	kind     int
	bare     bool // nothing was said but that it is text
	weight   float32
	parts    []uint32
}

// load reads the labels and sets providers apart: most to learn from, some to
// tune with, and some that are only looked at in the end.
func load(path string) (learn, tune, judge []example, err error) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return
	}
	var all []label
	same, total := map[string]float64{}, map[string]float64{}
	s := bufio.NewScanner(z)
	for s.Scan() {
		c := strings.Split(s.Text(), "\t")
		if len(c) != 4 {
			return nil, nil, nil, fmt.Errorf("odd line %q", s.Text())
		}
		all = append(all, label{c[0], c[1], c[2], c[3]})
		same[c[0]+"\t"+c[2]]++
	}
	if err = s.Err(); err != nil {
		return
	}
	// A name that a provider uses a hundred times isn't a hundred opinions.
	weigh := func(l label) float64 {
		w := 1 / math.Sqrt(same[l.provider+"\t"+l.name])
		if l.kind == bare {
			w *= doubt
		}
		return w
	}
	for _, l := range all {
		total[l.provider] += weigh(l)
	}
	for _, l := range all {
		field := l.name
		if l.parent != "" {
			field = l.parent + "." + field
		}
		e := example{provider: l.provider, field: field, bare: l.kind == bare, kind: max(0, slices.Index(names.Kinds, l.kind)), parts: names.Parts(field),
			weight: float32(weigh(l) * min(1, most/total[l.provider]))}
		h := fnv.New32a()
		h.Write([]byte(l.provider))
		switch h.Sum32() % 10 {
		case 0, 1:
			judge = append(judge, e)
		case 2:
			tune = append(tune, e)
		default:
			learn = append(learn, e)
		}
	}
	return
}

func train(args []string) error {
	learn, tune, _, err := load(args[0])
	if err != nil {
		return err
	}
	fmt.Printf("learning from %d, tuning with %d\n", len(learn), len(tune))
	n := len(names.Kinds)
	w, g := make([]float32, n<<bits), make([]float32, n<<bits)
	for i := range g {
		g[i] = calm
	}
	rng := rand.New(rand.NewPCG(1, 2))
	odds := func(parts []uint32, p []float64) {
		for k := range p {
			p[k] = 0
		}
		for _, h := range parts {
			row := int(h>>(32-bits)) * n
			for k := range p {
				p[k] += float64(w[row+k])
			}
		}
		softmax(p, 1)
	}
	p := make([]float64, n)
	var some []uint32
	for epoch := range int(epochs) {
		rng.Shuffle(len(learn), func(i, j int) { learn[i], learn[j] = learn[j], learn[i] })
		loss, sum := 0.0, 0.0
		for i := range learn {
			e := &learn[i]
			some = some[:0]
			for _, h := range e.parts {
				if rng.Float64() >= drop {
					some = append(some, h)
				}
			}
			odds(some, p)
			loss -= float64(e.weight) * math.Log(max(p[e.kind], 1e-12))
			sum += float64(e.weight)
			for k := range p {
				d := float32(p[k])
				if k == e.kind {
					d--
				}
				d *= e.weight
				for _, h := range some {
					at := int(h>>(32-bits))*n + k
					x := d + decay*w[at]
					g[at] += x * x
					w[at] -= rate * x / float32(math.Sqrt(float64(g[at]))+1e-6)
				}
			}
		}
		fmt.Printf("round %d: loss %.4f, on others %.4f\n", epoch+1, loss/sum, lossOf(odds, tune))
	}

	// One temperature for all, so that 90% sure means right nine times in ten.
	best, heat := math.Inf(1), 1.0
	for t := 0.3; t <= 3; t += 0.05 {
		l := lossOf(func(parts []uint32, p []float64) {
			for k := range p {
				p[k] = 0
			}
			for _, h := range parts {
				row := int(h>>(32-bits)) * n
				for k := range p {
					p[k] += float64(w[row+k])
				}
			}
			softmax(p, 1/t)
		}, tune)
		if l < best {
			best, heat = l, t
		}
	}
	size := make([]float64, len(w))
	for i, x := range w {
		size[i] = math.Abs(float64(x))
	}
	slices.Sort(size)
	top := size[len(size)*9999/10000] // the few beyond this are cut
	m := names.Model{Bits: bits, Scale: float32(top / 127 / heat), Weights: make([]int8, len(w))}
	for i, x := range w {
		m.Weights[i] = int8(max(-127, min(127, math.Round(float64(x)/top*127))))
	}
	// Words that a few providers use, so not somebody's own abbreviations.
	users := map[string]map[string]bool{}
	for _, e := range learn {
		for _, w := range names.Words(e.field) {
			if users[w] == nil {
				users[w] = map[string]bool{}
			}
			users[w][e.provider] = true
		}
	}
	known := 0
	m.Learn("id")
	for w, who := range users {
		if float64(len(who)) >= common {
			m.Learn(w)
			known++
		}
	}
	fmt.Printf("%d words, %d of them known\n", len(users), known)
	fmt.Printf("temperature %.2f, loss %.4f, largest weight %.2f\n", heat, best, top)
	return os.WriteFile(args[1], m.Write(), 0o644)
}

func softmax(p []float64, by float64) {
	top, sum := math.Inf(-1), 0.0
	for k := range p {
		p[k] *= by
		top = max(top, p[k])
	}
	for k := range p {
		p[k] = math.Exp(p[k] - top)
		sum += p[k]
	}
	for k := range p {
		p[k] /= sum
	}
}

func lossOf(odds func([]uint32, []float64), on []example) float64 {
	p := make([]float64, len(names.Kinds))
	loss, sum := 0.0, 0.0
	for i := range on {
		odds(on[i].parts, p)
		loss -= float64(on[i].weight) * math.Log(max(p[on[i].kind], 1e-12))
		sum += float64(on[i].weight)
	}
	return loss / sum
}
