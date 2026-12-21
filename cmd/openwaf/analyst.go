package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"

	"openwaf/internal/analyst"
	"openwaf/internal/config"
)

// provider picks the AI. Subscriptions have no budget, since runs cost nothing
// extra there.
func provider(cfg *config.Config, o options) (analyst.Provider, analyst.Options, error) {
	ai, model := cfg.Tuner.AI, cfg.Tuner.Model
	if o.ai != "" && o.ai != ai {
		ai, model = o.ai, ""
	}
	if o.model != "" {
		model = o.model
	}
	switch ai {
	case "claude":
		if model == "" {
			model = "claude-opus-5-6"
		}
		return &analyst.API{Model: model}, analyst.Options{Paid: true}, nil
	case "claude-code":
		if model == "" {
			model = "opus"
		}
		return &analyst.ClaudeCode{Model: model}, analyst.Options{}, nil
	case "codex":
		return &analyst.Codex{Model: model}, analyst.Options{}, nil
	case "command":
		if len(cfg.Tuner.Command) == 0 {
			return nil, analyst.Options{}, errors.New("tuner.command doesn't say which program to run")
		}
		return &analyst.Command{Args: cfg.Tuner.Command}, analyst.Options{}, nil
	case "off":
		return nil, analyst.Options{}, errors.New("tuner.ai is off")
	}
	return nil, analyst.Options{}, fmt.Errorf("--ai %s: use claude, claude-code or codex", ai)
}

func open(ctx context.Context, cfg *config.Config, o options) (analyst.Desk, error) {
	if o.via != "" {
		return analyst.Remote(ctx, strings.Fields(o.via))
	}
	return &analyst.Local{Cfg: cfg}, nil
}

func analyse(ctx context.Context, cfg *config.Config, o options, args []string, out, errOut io.Writer) error {
	p, opts, err := provider(cfg, o)
	if err != nil {
		return err
	}
	if !slices.Contains(args, "once") {
		slog.SetDefault(slog.New(slog.NewTextHandler(errOut, nil)))
		slog.Info("looking over the results once a day", "with", p.Name())
		analyst.Loop(ctx, func() (analyst.Desk, error) { return open(ctx, cfg, o) }, p, opts)
		return nil
	}
	d, err := open(ctx, cfg, o)
	if err != nil {
		return err
	}
	defer d.Close()
	fmt.Fprintf(errOut, "Asking %s. This can take a few minutes.\n", p.Name())
	e, err := analyst.Run(ctx, d, p, opts)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, e.Summary)
	if len(e.Answers) == 0 {
		fmt.Fprintln(out, "No proposals.")
	}
	for _, a := range e.Answers {
		fmt.Fprintln(out, "  "+a)
	}
	cost := ""
	if e.USD > 0 {
		cost = fmt.Sprintf(", $%.2f", e.USD)
	}
	fmt.Fprintf(out, "%d rounds, %d lookups%s. See openwaf status for what becomes of the proposals.\n", e.Rounds, e.Lookups, cost)
	return nil
}

func brief(ctx context.Context, cfg *config.Config, o options, out io.Writer) error {
	d, err := open(ctx, cfg, o)
	if err != nil {
		return err
	}
	defer d.Close()
	r, err := d.Report(ctx)
	if err != nil {
		return err
	}
	system, text := analyst.Brief(r)
	_, err = fmt.Fprintf(out, "%s\n\n%s", system, text)
	return err
}

// desk answers an analyst that runs elsewhere. It is not meant for people.
func desk(ctx context.Context, cfg *config.Config, _ []string, out, _ io.Writer) error {
	return analyst.Serve(ctx, &analyst.Local{Cfg: cfg}, os.Stdin, out)
}
