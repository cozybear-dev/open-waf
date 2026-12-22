package main

import (
	"fmt"
	"math"
	"os"
	"slices"
	"strings"

	"openwaf/internal/names"
)

type guesser func(field string) names.Odds

// test shows how well the model does on providers it hasn't seen, next to a
// plain table that knows the last word of each name.
func test(args []string) error {
	learn, tune, judge, err := load(args[0])
	if err != nil {
		return err
	}
	b, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}
	m, err := names.Read(b)
	if err != nil {
		return err
	}
	table := lastWords(learn)
	on := judge
	if len(args) > 3 && args[3] == "tune" {
		on = tune
	}
	// Where nothing was said, there is nothing to be right about.
	unsaid := slices.DeleteFunc(slices.Clone(on), func(e example) bool { return !e.bare })
	on = slices.DeleteFunc(on, func(e example) bool { return e.bare })
	for _, x := range []struct {
		name string
		g    guesser
	}{{"model", m.Guess}, {"table of last words", table}} {
		loss, all := 0.0, 0.0
		for _, e := range on {
			o := x.g(e.field)
			if len(o) == 0 { // no opinion
				o = names.Odds{names.Any: 0.6}
			}
			loss -= float64(e.weight) * math.Log(max(o[names.Kinds[e.kind]], 1e-3))
			all += float64(e.weight)
		}
		fmt.Printf("\nloss %.4f: %s, on %d declarations of other providers\n", loss/all, x.name, len(on))
		fmt.Println("  sure from   strict fields it names   and is right about   mere text it names")
		for _, t := range []float64{0.5, 0.7, 0.8, 0.9, 0.95} {
			strict, named, claims, right := 0.0, 0.0, 0.0, 0.0
			for _, e := range on {
				w, truth := float64(e.weight), names.Kinds[e.kind]
				kind, p := x.g(e.field).Best()
				if truth != names.Any {
					strict += w
				}
				if kind == names.Any || p < t {
					continue
				}
				claims += w
				if fits(kind, truth) {
					right += w
					named += w
				}
			}
			mere, all := 0.0, 0.0
			for _, e := range unsaid {
				all += float64(e.weight)
				if kind, p := x.g(e.field).Best(); kind != names.Any && p >= t {
					mere += float64(e.weight)
				}
			}
			fmt.Printf("  %.2f        %5.1f%%                   %5.1f%%                %5.1f%%\n", t, 100*named/strict, 100*right/max(claims, 1e-9), 100*mere/all)
		}
	}
	fmt.Println("\nIf visitors nearly all send one kind of value, is that what the field is for?")
	fmt.Println("  bar    table: finds, wrongly   model: finds, wrongly (share of strict fields, and of fields for anything)")
	for _, t := range []float64{0.4, 0.5, 0.6, 0.7, 0.8, 0.9} {
		fmt.Printf("  %.2f ", t)
		for _, g := range []guesser{table, m.Guess} {
			strict, found, open, wrong := 0.0, 0.0, 0.0, 0.0
			for _, e := range on {
				w, truth := float64(e.weight), names.Kinds[e.kind]
				o := g(e.field)
				if truth != names.Any {
					strict += w
					if o.Holds(truth) >= t {
						found += w
					}
					continue
				}
				for _, k := range names.Kinds[1:] {
					open += w
					if o.Holds(k) >= t {
						wrong += w
					}
				}
			}
			fmt.Printf("        %5.1f%% %5.1f%%", 100*found/strict, 100*wrong/open)
		}
		fmt.Println()
	}
	fmt.Println("\nVisitors have only sent numbers so far. Does the name say that it can be anything?")
	fmt.Println("  below   number fields, wrongly   text fields, rightly")
	for _, t := range []float64{0.05, 0.1, 0.15, 0.2, 0.3, 0.4} {
		numbers, wrong, texts, right := 0.0, 0.0, 0.0, 0.0
		count := func(e example) {
			o := m.Guess(e.field)
			w, low := float64(e.weight), len(o) > 0 && o.Holds(names.Int) < t
			switch names.Kinds[e.kind] {
			case names.Int, names.Decimal:
				if numbers += w; low {
					wrong += w
				}
			case names.Any:
				if texts += w; low {
					right += w
				}
			}
		}
		for _, e := range on {
			count(e)
		}
		for _, e := range unsaid {
			count(e)
		}
		fmt.Printf("  %.2f    %5.1f%%                   %5.1f%%\n", t, 100*wrong/numbers, 100*right/texts)
	}
	web, err := os.ReadFile(args[2])
	if err != nil {
		return err
	}
	for _, x := range []struct {
		name string
		g    guesser
	}{{"model", m.Guess}, {"table of last words", table}} {
		for _, t := range []float64{0.5, 0.6, 0.7} {
			strict, found := 0, 0
			var missed, wrong []string
			for line := range strings.Lines(string(web)) {
				c := strings.Split(strings.TrimSpace(line), "\t")
				if len(c) < 2 || c[0][0] == '#' {
					continue
				}
				o := x.g(c[0])
				if c[1] != names.Any {
					strict++
					if o.Holds(c[1]) >= t {
						found++
					} else {
						missed = append(missed, c[0])
					}
				}
				for _, k := range names.Kinds[1:] {
					if o.Holds(k) >= t && !slices.ContainsFunc(c[1:], func(ok string) bool { return fits(k, ok) || (k == names.Int && ok == names.Decimal) }) {
						wrong = append(wrong, fmt.Sprintf("%s=%s(%.2f)", c[0], k, o.Holds(k)))
					}
				}
			}
			fmt.Printf("\n%s, web names, bar %.2f: finds %d of %d strict fields\n  misses: %s\n  would believe: %s\n", x.name, t, found, strict, strings.Join(missed, " "), strings.Join(wrong, " "))
		}
	}
	return nil
}

// fits reports whether a claim does no harm: whoever accepts decimal numbers
// accepts whole ones.
func fits(claim, truth string) bool {
	return claim == truth || (claim == names.Decimal && truth == names.Int)
}

func lastWords(from []example) guesser {
	count := map[string]map[string]float64{}
	last := func(field string) string {
		w := names.Words(field)
		if len(w) == 0 {
			return ""
		}
		return w[len(w)-1]
	}
	for _, e := range from {
		l := last(e.field)
		if count[l] == nil {
			count[l] = map[string]float64{names.Any: 0.5}
		}
		count[l][names.Kinds[e.kind]] += float64(e.weight)
	}
	return func(field string) names.Odds {
		out, sum := names.Odds{}, 0.0
		for _, n := range count[last(field)] {
			sum += n
		}
		if sum == 0 {
			return names.Odds{names.Any: 1}
		}
		for k, n := range count[last(field)] {
			out[k] = n / sum
		}
		return out
	}
}
