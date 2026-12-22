// Command lab tries openwaf on real apps and recorded traffic. Run it through
// scripts/lab, which starts what it needs.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"

	"openwaf/internal/lab"
)

const usage = `Usage: lab <command>

  prepare <traffic folder>            sort the recorded traffic by site
  traffic [flags] <traffic folder>    learn from recorded traffic and try the rest
  look <app>                          set an app up, visit it a few times and show every request
  report <results folder>             the results as Markdown
  texts <data> <results> <traffic>    judge honest texts and attacks one by one
  apps [flags] <traffic folder>       have people use the real apps, then attack them
`

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "lab:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%s", usage)
	}
	switch args[0] {
	case "prepare":
		n, err := lab.Prepare(filepath.Join(args[1], "legitimate.zip"), filepath.Join(args[1], "sites"), 100, 4)
		fmt.Println(n, "sites")
		return err
	case "traffic":
		return traffic(args[1:])
	case "look":
		return look(args[1])
	case "apps":
		return apps(args[1:])
	case "texts":
		all, err := lab.ReadAttacks(filepath.Join(args[3], "malicious.zip"))
		if err != nil {
			return err
		}
		res, err := lab.Texts(all, args[1])
		if err != nil {
			return err
		}
		return save(args[2], "texts", res)
	case "report":
		b, err := lab.Report(args[1])
		os.Stdout.Write(b)
		return err
	}
	return fmt.Errorf("%s", usage)
}

func traffic(args []string) error {
	o := lab.DefaultTraffic
	fs := flag.NewFlagSet("traffic", flag.ExitOnError)
	site := fs.String("site", "", "just the sites with this in their name")
	like := fs.String("like", "", "just the sites that have a result in this folder, to compare with")
	sites := fs.Int("sites", 0, "how many sites, drawn at random; 0 for all")
	workers := fs.Int("workers", 5, "sites at a time")
	out := fs.String("out", "", "folder for the results; sites that have one already are skipped")
	fs.Uint64Var(&o.Seed, "seed", o.Seed, "seed")
	fs.IntVar(&o.Days, "days", o.Days, "days to learn")
	fs.IntVar(&o.Regulars, "regulars", o.Regulars, "regular visitors")
	fs.StringVar(&o.Dir, "data", os.TempDir(), "folder for openwaf's data")
	profile := fs.String("profile", "", "file for a processor profile")
	fs.Parse(args)
	if *profile != "" {
		f, err := os.Create(*profile)
		if err != nil {
			return err
		}
		defer f.Close()
		pprof.StartCPUProfile(f)
		defer pprof.StopCPUProfile()
	}
	files, err := filepath.Glob(filepath.Join(fs.Arg(0), "sites", "*.json.gz"))
	if err != nil || len(files) == 0 {
		return fmt.Errorf("no sites; run prepare first")
	}
	slices.Sort(files)
	files = slices.DeleteFunc(files, func(f string) bool { return !strings.Contains(filepath.Base(f), *site) })
	if *like != "" {
		files = slices.DeleteFunc(files, func(f string) bool { _, err := os.Stat(result(*like, f)); return err != nil })
	}
	if *sites > 0 {
		rand.New(rand.NewPCG(o.Seed, 7)).Shuffle(len(files), func(i, j int) { files[i], files[j] = files[j], files[i] })
		files = files[:min(*sites, len(files))]
	}
	if *out != "" {
		all := len(files)
		files = slices.DeleteFunc(files, func(f string) bool { _, err := os.Stat(result(*out, f)); return err == nil })
		fmt.Printf("%d sites, %d of them done before\n", all, all-len(files))
	}
	attacks, err := lab.ReadAttacks(filepath.Join(fs.Arg(0), "malicious.zip"))
	if err != nil {
		return err
	}
	var mu sync.Mutex
	var failed error
	done := 0
	lab.Each(len(files), *workers, func(i int) {
		r := lab.Replay(files[i], attacks, o)
		mu.Lock()
		defer mu.Unlock()
		done++
		failed = errors.Join(failed, save(*out, files[i], r))
		fmt.Printf("%d/%d %s: learning %d of %d refused, known %d of %d, new %d of %d (OWASP %d), rules %v, %.0f s %s\n", done, len(files), r.Site,
			r.Learning.Refused, r.Learning.Sent, r.Known.Refused, r.Known.Sent, r.New.Refused, r.New.Sent, r.New.Classic, r.Rules, r.Seconds, r.Error)
	})
	return failed
}

func result(dir, file string) string {
	return filepath.Join(dir, strings.TrimSuffix(strings.TrimSuffix(filepath.Base(file), ".gz"), ".json")+".json")
}

func save(dir, name string, v any) error {
	if dir == "" {
		return nil
	}
	b, err := json.MarshalIndent(v, "", " ")
	if err == nil {
		err = os.MkdirAll(dir, 0o755)
	}
	if err == nil {
		err = os.WriteFile(result(dir, name), append(b, '\n'), 0o644)
	}
	return err
}

func find(name string) *lab.App {
	for _, a := range lab.Apps {
		if a.Name == name {
			return a
		}
	}
	return nil
}

func look(name string) error {
	a := find(name)
	if a == nil {
		return fmt.Errorf("no app called %q", name)
	}
	return a.Look(lab.DefaultApp, os.Stdout)
}

func apps(args []string) error {
	o := lab.DefaultApp
	fs := flag.NewFlagSet("apps", flag.ExitOnError)
	only := fs.String("only", "", "just this app")
	out := fs.String("out", "", "folder for the results")
	ready := fs.Bool("ready", false, "the apps have been set up already")
	fs.Uint64Var(&o.Seed, "seed", o.Seed, "seed")
	fs.IntVar(&o.Days, "days", o.Days, "days to learn")
	fs.IntVar(&o.After, "after", o.After, "days to measure")
	fs.IntVar(&o.Regulars, "regulars", o.Regulars, "regular visitors")
	fs.StringVar(&o.Data, "data", os.TempDir(), "folder for openwaf's data")
	fs.Parse(args)
	var err error
	if o.Attack, err = lab.ReadAttacks(filepath.Join(fs.Arg(0), "malicious.zip")); err != nil {
		return err
	}
	list := lab.Apps
	if *only != "" {
		a := find(*only)
		if a == nil {
			return fmt.Errorf("no app called %q", *only)
		}
		list = []*lab.App{a}
	}
	var mu sync.Mutex
	var failed error
	lab.Each(len(list), len(list), func(i int) {
		r := lab.AppResult{App: list[i].Name}
		if !*ready {
			if err := list[i].Prepare(o); err != nil {
				r.Error = err.Error()
			}
		}
		if r.Error == "" {
			r = list[i].Run(o)
		}
		mu.Lock()
		defer mu.Unlock()
		failed = errors.Join(failed, save(*out, r.App, r))
		fmt.Printf("%s: learning %d of %d refused, after %d of %d (%d of %d people), rules %v, answers %v, %.0f s %s\n", r.App, r.Learning.Refused, r.Learning.Sent, r.After.Refused, r.After.Sent, r.Hit, r.People, r.Rules, r.Statuses, r.Seconds, r.Error)
	})
	return failed
}
