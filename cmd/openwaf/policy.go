package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"openwaf/internal/breaker"
	"openwaf/internal/clients"
	"openwaf/internal/config"
	"openwaf/internal/control"
	"openwaf/internal/features"
	"openwaf/internal/learn"
	"openwaf/internal/limits"
	"openwaf/internal/mapper"
	"openwaf/internal/policy"
	"openwaf/internal/proxy"
	"openwaf/internal/tuner"
)

func tune(ctx context.Context, cfg *config.Config, args []string, _, errOut io.Writer) error {
	slog.SetDefault(slog.New(slog.NewTextHandler(errOut, nil)))
	t, err := tuner.New(cfg, time.Now)
	if err != nil {
		return err
	}
	if slices.Contains(args, "once") {
		return t.Step()
	}
	slog.Info("tuning", "data", cfg.DataDir)
	t.Run(ctx)
	return nil
}

func mapApp(ctx context.Context, cfg *config.Config, o options, out io.Writer) error {
	h := http.Header{}
	for _, line := range o.headers {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return fmt.Errorf("--header %q should look like \"Name: value\"", line)
		}
		h.Add(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	if o.release { // first, since looking around takes a while and may fail
		if err := ask(filepath.Join(cfg.DataDir, "control"), "release", ""); err != nil {
			return err
		}
		fmt.Fprintln(out, "New parameters won't count against anyone for the next two days.")
	}
	res, err := mapper.Map(ctx, mapper.Options{Upstream: cfg.UpstreamURL(), Host: o.host, Header: h, OpenAPI: cfg.OpenAPI})
	if err != nil {
		return err
	}
	if err := res.Save(cfg.DataDir); err != nil {
		return err
	}
	declared := 0
	for _, f := range res.Fields {
		if len(f.Types) > 0 {
			declared++
		}
	}
	fmt.Fprintf(out, "Looked at %d pages. Found %d inputs, %d of them with a declared type.\n", res.Pages, len(res.Fields), declared)
	return nil
}

func ask(dir, op, key string) error {
	res, err := control.Send(dir, control.Request{Op: op, Key: key}, 30*time.Second)
	if err != nil {
		return err
	}
	if !res.OK {
		return errors.New(res.Error)
	}
	return nil
}

func freeze(op string) command {
	return func(_ context.Context, cfg *config.Config, _ []string, out, _ io.Writer) error {
		if err := ask(tuner.ControlDir(cfg), op, ""); err != nil {
			return err
		}
		fmt.Fprintln(out, map[string]string{"freeze": "The rules stay as they are until you run openwaf unfreeze.", "unfreeze": "The tuner may change rules again."}[op])
		return nil
	}
}

func status(_ context.Context, cfg *config.Config, _ []string, out, _ io.Writer) error {
	s, err := tuner.ReadStatus(cfg)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	if cfg.Watching() {
		fmt.Fprintln(w, "Mode\tonly watching, nobody is refused")
	}
	fmt.Fprintf(w, "Policy\tversion %d\n", s.Version)
	switch {
	case s.Step.IsZero():
		fmt.Fprintln(w, "Tuner\thas not run yet")
	case s.Frozen:
		fmt.Fprintln(w, "Tuner\tfrozen by you")
	default:
		fmt.Fprintf(w, "Tuner\tlast ran %s ago\n", time.Since(s.Step).Round(time.Minute))
	}
	fmt.Fprintf(w, "Visitors\t%d in the last week; what %d of them do counts as normal\n", s.Visitors, s.Need)
	switch {
	case !cfg.Analyst:
		fmt.Fprintln(w, "Analyst\tswitched off")
	case !s.Looked.IsZero():
		fmt.Fprintf(w, "Analyst\tlast looked %s ago\n", time.Since(s.Looked).Round(time.Minute))
	}
	modes := map[policy.Mode]int{}
	for _, l := range s.Rules {
		modes[l.Rule.Mode]++
	}
	fmt.Fprintf(w, "Rules\t%d blocking, %d raising suspicion, %d on trial\n", modes[policy.Block], modes[policy.Score], modes[policy.Shadow])
	if cfg.Limits {
		fmt.Fprintf(w, "Limits\t%s\n", map[bool]string{true: "on sign-ins, and on how much of your content someone can open", false: "on sign-ins; for those on what visitors open, more has to be known"}[len(s.Items) > 0])
	}
	list, err := clients.ReadSnapshot(filepath.Join(cfg.DataDir, "clients.json"), time.Now())
	if err != nil {
		return err
	}
	blocked, watched := 0, 0
	for _, c := range list {
		if c.Stage >= 4 {
			blocked++
		} else if c.Stage > 0 {
			watched++
		}
	}
	fmt.Fprintf(w, "Clients\t%d blocked, %d under suspicion\n", blocked, watched)
	b, err := breaker.Read(proxy.BreakerPath(cfg))
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "%s\t%s in the last week\n", map[bool]string{false: "Refused", true: "Would refuse"}[cfg.Watching()], refusals(s.Refused))
	fmt.Fprintf(w, "Bait\t%s in the last month\n", caught(s.Caught))
	if time.Now().Before(b.Release) {
		fmt.Fprintf(w, "Release\tsettling in until %s\n", b.Release.Local().Format("2 Jan 15:04"))
	}
	w.Flush()
	if len(s.Held) > 0 {
		fmt.Fprintln(out, "\nWaiting for you:")
		for _, h := range s.Held {
			fmt.Fprintf(out, "  %s  %s\n            %s (%d visitors, %d networks)\n", h.ID, h.Rule, h.Why, h.Clients, h.Nets)
			if h.Advice != "" {
				fmt.Fprintf(out, "            the analyst says %s: %s\n", h.Advice, h.AdviceWhy)
			}
		}
		fmt.Fprintln(out, "Use openwaf policy accept <id> or dismiss <id>.")
	}
	var testing []string
	for _, p := range s.Proposals {
		if p.Done.IsZero() && p.Status != "waiting for you" {
			testing = append(testing, line(p))
		}
	}
	var active []string
	for _, p := range s.Proposals {
		if p.Status == "in force" {
			active = append(active, line(p))
		}
	}
	if n := len(active); n > 0 {
		fmt.Fprintf(out, "\nBrought about by the analyst, to be undone with openwaf policy undo <P...>:\n%s\n", strings.Join(active[max(0, n-8):], "\n"))
	}
	if len(testing) > 0 {
		fmt.Fprintf(out, "\nProposed by the analyst and being tested:\n%s\n", strings.Join(testing, "\n"))
	}
	if n := len(s.Log); n > 0 {
		fmt.Fprintln(out, "\nLatest changes:")
		for _, c := range s.Log[max(0, n-8):] {
			printChange(out, c)
		}
	}
	return nil
}

// bait puts a piece of bait in words, from the name it has in the logs.
func bait(name string) string {
	if s, ok := map[string]string{"link": "the hidden link", "comment": "the hidden comment", "robots": "robots.txt", "cookie": "the bait cookie", "secret": "a made-up password"}[name]; ok {
		return s
	}
	return name
}

func caught(c learn.Caught) string {
	if c.Visitors == 0 {
		return "nobody took it"
	}
	names := slices.SortedFunc(maps.Keys(c.By), func(a, b string) int { return cmp.Or(c.By[b]-c.By[a], strings.Compare(a, b)) })
	var most []string
	for _, n := range names[:min(3, len(names))] {
		most = append(most, fmt.Sprintf("%s (%d)", bait(n), c.By[n]))
	}
	return fmt.Sprintf("%d visitors caught, most of them by %s", c.Visitors, strings.Join(most, ", "))
}

func refusals(r learn.Refusals) string {
	switch {
	case r.Requests == 0:
		return "nothing"
	case r.Regulars == 0:
		return fmt.Sprintf("%d requests from %d visitors, no regulars", r.Requests, r.Visitors)
	}
	return fmt.Sprintf("%d requests from %d visitors, %d of them regulars", r.Requests, r.Visitors, r.Regulars)
}

// line says in one line what a proposal comes down to.
func line(p tuner.Filed) string {
	what := p.Kind
	switch p.Kind {
	case "tighten":
		what = fmt.Sprintf("only accept %s in %s", policy.Rule{Types: kinds(p.Types), MaxLen: p.MaxLen}, p.Rule)
	case "exclude":
		what = fmt.Sprintf("ignore attack rule %d on %s", p.AttackRule, p.Page)
	case "temporary":
		what = fmt.Sprintf("refuse text with %s in %s on %s", strings.Join(p.Signs, ", "), p.Field, p.Page)
	case "add_bait":
		what = "use " + p.Path + " as bait"
	case "retire_bait":
		what = "stop using " + bait(p.Path) + " as bait"
	case "merge":
		what = "treat the pages under " + p.Path + " as one"
	}
	return fmt.Sprintf("  %s  %s: %s", p.ID, what, p.Why)
}

func kinds(in []string) (out []features.Type) {
	for _, k := range in {
		out = append(out, features.Type(k))
	}
	return out
}

func printChange(out io.Writer, c tuner.Change) {
	fmt.Fprintf(out, "  %s  v%d  %s %s", c.At.Local().Format("2 Jan 15:04"), c.Version, c.Rule, c.What)
	if c.Why != "" {
		fmt.Fprintf(out, " (%s)", c.Why)
	}
	fmt.Fprintln(out)
}

const policyUsage = `use one of:
  openwaf policy list                     every rule, what it accepts and how far it has come
  openwaf policy log                      what changed and why
  openwaf policy diff <version> [version] what differs between versions
  openwaf policy accept <id>              apply a change that is waiting for you
  openwaf policy dismiss <id>             or drop it
  openwaf policy undo <P...>              end a change the analyst brought about
  openwaf policy rollback <version>       return to an earlier version
  openwaf policy pin <rule>               never change a rule
  openwaf policy unpin <rule>`

func policyCmd(_ context.Context, cfg *config.Config, args []string, out, _ io.Writer) error {
	if len(args) == 0 {
		return errors.New(policyUsage)
	}
	arg := strings.Join(args[1:], " ")
	switch args[0] {
	case "list":
		s, err := tuner.ReadStatus(cfg)
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "RULE\tMODE\tACCEPTS\tNOTE")
		for _, k := range slices.Sorted(maps.Keys(s.Rules)) {
			l := s.Rules[k]
			accepts := l.Rule.String()
			switch _, field, _ := strings.Cut(k, "|"); field {
			case "params":
				accepts = "known parameters"
			case "path":
				accepts = "the usual kind of address"
			}
			note := l.Note
			if l.Pinned {
				note = "pinned"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", k, l.Rule.Mode, accepts, note)
		}
		if len(s.Items) > 0 {
			fmt.Fprintln(w, "\nPAGE\tDIFFERENT ONES IN AN HOUR\tFOR REGULARS\tMORE ROOM FOR")
			for _, k := range slices.Sorted(maps.Keys(s.Items)) {
				l, more := s.Items[k], []string{}
				for _, who := range slices.Sorted(maps.Keys(l.Own)) {
					more = append(more, fmt.Sprintf("%s (%d)", who, l.Own[who]))
				}
				switch {
				case k == policy.Missing:
					k = "addresses that aren't there"
				case k == policy.Other:
					k = "any page that few people use"
				}
				if l.Max == policy.NoLimit {
					fmt.Fprintf(w, "%s\tno limit\t\t\n", k)
					continue
				}
				fmt.Fprintf(w, "%s\t%d\t%d\t%s\n", k, l.Max, l.Max*limits.RegularShare, strings.Join(more, ", "))
			}
		}
		return w.Flush()
	case "log":
		s, err := tuner.ReadStatus(cfg)
		for _, c := range s.Log {
			printChange(out, c)
		}
		return err
	case "diff":
		if len(args) < 2 {
			return errors.New(policyUsage)
		}
		from, err := version(cfg, args[1])
		if err != nil {
			return err
		}
		to := policy.NewStore(filepath.Join(cfg.DataDir, "policy", "current.json"))
		if len(args) > 2 {
			if to, err = version(cfg, args[2]); err != nil {
				return err
			}
		} else if err := to.Reload(); err != nil {
			return err
		}
		a, b := from.Current().Rules(), to.Current().Rules()
		show := func(r policy.Rule) string { return fmt.Sprintf("%s: %s", r.Mode, r) }
		n := 0
		for _, k := range slices.Sorted(maps.Keys(merged(a, b))) {
			x, had := a[k]
			y, has := b[k]
			switch {
			case !had:
				fmt.Fprintf(out, "+ %s  %s\n", k, show(y))
			case !has:
				fmt.Fprintf(out, "- %s  %s\n", k, show(x))
			case show(x) != show(y):
				fmt.Fprintf(out, "~ %s\n    was  %s\n    now  %s\n", k, show(x), show(y))
			default:
				continue
			}
			n++
		}
		if n == 0 {
			fmt.Fprintln(out, "No difference.")
		}
		return nil
	case "accept", "dismiss", "undo", "rollback", "pin", "unpin":
		if arg == "" {
			return errors.New(policyUsage)
		}
		if err := ask(tuner.ControlDir(cfg), args[0], arg); err != nil {
			return err
		}
		fmt.Fprintln(out, "Done.")
		return nil
	}
	return errors.New(policyUsage)
}

func merged[V any](a, b map[string]V) map[string]bool {
	out := map[string]bool{}
	for k := range a {
		out[k] = true
	}
	for k := range b {
		out[k] = true
	}
	return out
}

func version(cfg *config.Config, v string) (*policy.Store, error) {
	n, err := strconv.Atoi(v)
	path := filepath.Join(cfg.DataDir, "policy", "history", strconv.Itoa(n)+".json")
	s := policy.NewStore(path)
	if err == nil {
		err = s.Reload()
	}
	if err != nil || s.Current().Version != n {
		return nil, fmt.Errorf("version %s is not in the history", v)
	}
	return s, nil
}
