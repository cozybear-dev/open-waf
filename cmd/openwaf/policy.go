package main

import (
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

	"openwaf/internal/analyst"
	"openwaf/internal/breaker"
	"openwaf/internal/clients"
	"openwaf/internal/config"
	"openwaf/internal/control"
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
	if b, err := (&analyst.Local{Cfg: cfg}).Books(context.Background()); err != nil {
		fmt.Fprintf(w, "AI\tits books are unreadable: %v\n", err)
	} else if n := len(b.Entries); n > 0 {
		e := b.Entries[n-1]
		what := fmt.Sprintf("made %d proposals", e.Proposals)
		if e.Error != "" {
			what = "failed: " + e.Error
		}
		fmt.Fprintf(w, "AI\t%s, %s ago, %s\n", e.With, time.Since(e.At).Round(time.Minute), what)
		if m := b.Month(time.Now()); m > 0 {
			fmt.Fprintf(w, "Spent\t$%.2f this month\n", m)
		}
	}
	modes := map[policy.Mode]int{}
	for _, l := range s.Rules {
		modes[l.Rule.Mode]++
	}
	fmt.Fprintf(w, "Rules\t%d blocking, %d raising suspicion, %d on trial\n", modes[policy.Block], modes[policy.Score], modes[policy.Shadow])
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
	if time.Now().Before(b.Release) {
		fmt.Fprintf(w, "Release\tsettling in until %s\n", b.Release.Local().Format("2 Jan 15:04"))
	}
	w.Flush()
	if len(s.Held) > 0 {
		fmt.Fprintln(out, "\nWaiting for you:")
		for _, h := range s.Held {
			fmt.Fprintf(out, "  %s  %s\n            %s (%d visitors, %d networks)\n", h.ID, h.Rule, h.Why, h.Clients, h.Nets)
			if h.Advice != "" {
				fmt.Fprintf(out, "            the AI says %s: %s\n", h.Advice, h.AdviceWhy)
			}
		}
		fmt.Fprintln(out, "Use openwaf policy accept <id> or dismiss <id>.")
	}
	if n := len(s.Notes); n > 0 {
		fmt.Fprintln(out, "\nNotes from the AI:")
		for _, x := range s.Notes[max(0, n-3):] {
			fmt.Fprintf(out, "  %s  %s\n", x.At.Local().Format("2 Jan"), x.Text)
		}
	}
	var testing []string
	for _, p := range s.Proposals {
		if p.Done.IsZero() {
			testing = append(testing, fmt.Sprintf("  %s  %s %s%s: %s", p.ID, p.Kind, p.Rule, p.Path, p.Why))
		}
	}
	var active []string
	for _, p := range s.Proposals {
		if p.Status == "in force" && p.Kind != "note" && p.Kind != "advise" {
			active = append(active, fmt.Sprintf("  %s  %s %s%s%s: %s", p.ID, p.Kind, p.Rule, p.Page, p.Path, p.Why))
		}
	}
	if n := len(active); n > 0 {
		fmt.Fprintf(out, "\nBrought about by the AI, to be undone with openwaf policy undo <P...>:\n%s\n", strings.Join(active[max(0, n-8):], "\n"))
	}
	if len(testing) > 0 {
		fmt.Fprintf(out, "\nProposed by the AI and being tested:\n%s\n", strings.Join(testing, "\n"))
	}
	if n := len(s.Log); n > 0 {
		fmt.Fprintln(out, "\nLatest changes:")
		for _, c := range s.Log[max(0, n-8):] {
			printChange(out, c)
		}
	}
	return nil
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
  openwaf policy undo <P...>              end a change the AI brought about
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
