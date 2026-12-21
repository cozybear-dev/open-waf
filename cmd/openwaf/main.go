// Command openwaf is a web application firewall that learns how an app is
// normally used.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"openwaf/internal/clients"
	"openwaf/internal/config"
	"openwaf/internal/control"
	"openwaf/internal/events"
	"openwaf/internal/policy"
	"openwaf/internal/proxy"
)

const usage = `Usage: openwaf <command> [-c openwaf.yaml]

  proxy                 run the firewall
  tuner                 run the part that learns and adjusts the rules
  analyst [once]        have an AI look over the results and propose changes
  brief                 print exactly what the AI would get to see
  map [--release]       look at the app from the outside; with --release after an update
  status                overview: rules, clients, recent changes
  explain <reference>   show why a request was refused
  client show           list clients under suspicion
  client unblock <id>   release a client
  policy ...            list, log, diff, accept, dismiss, undo, rollback, pin, unpin
  freeze, unfreeze      stop or allow automatic changes
  check                 check the configuration and policy

analyst and brief take --ai <claude, claude-code or codex>, --model <name> and
--via <command>, for when the data is elsewhere, for example
  openwaf analyst --ai claude-code --via "docker compose exec -T tuner openwaf"

map also takes --host <public hostname> and --header "Name: value", for example
with the cookie of a test account.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

type command = func(context.Context, *config.Config, []string, io.Writer, io.Writer) error

type options struct {
	release bool
	host    string
	headers []string

	ai, model, via string
}

func run(ctx context.Context, args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(errOut, usage)
		return 2
	}
	var o options
	commands := map[string]command{
		"proxy": serve, "check": check, "explain": explain, "client": client, "tuner": tune, "status": status, "policy": policyCmd,
		"analyst": func(ctx context.Context, cfg *config.Config, args []string, out, errOut io.Writer) error {
			return analyse(ctx, cfg, o, args, out, errOut)
		},
		"brief": func(ctx context.Context, cfg *config.Config, _ []string, out, _ io.Writer) error {
			return brief(ctx, cfg, o, out)
		},
		"desk":   desk,
		"freeze": freeze("freeze"), "unfreeze": freeze("unfreeze"),
		"map": func(ctx context.Context, cfg *config.Config, _ []string, out, _ io.Writer) error {
			return mapApp(ctx, cfg, o, out)
		},
	}
	cmd, ok := commands[args[0]]
	if !ok {
		fmt.Fprint(errOut, usage)
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(errOut)
	path := fs.String("c", "openwaf.yaml", "configuration file")
	if args[0] == "map" {
		fs.BoolVar(&o.release, "release", false, "a new version of the app has just gone live")
		fs.StringVar(&o.host, "host", "", "public hostname of the app")
		fs.Func("header", "header to send, such as a test login", func(s string) error { o.headers = append(o.headers, s); return nil })
	}
	if args[0] == "analyst" || args[0] == "brief" {
		fs.StringVar(&o.ai, "ai", "", "which AI to ask, instead of tuner.ai")
		fs.StringVar(&o.model, "model", "", "which model, instead of tuner.model")
		fs.StringVar(&o.via, "via", "", "command that runs openwaf where the data is")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	var cfg *config.Config
	var err error
	if o.via != "" {
		cfg = config.Default() // the settings are on the other side
	} else {
		cfg, err = config.Load(*path)
	}
	if err == nil {
		err = cmd(ctx, cfg, fs.Args(), out, errOut)
	}
	if err != nil {
		fmt.Fprintln(errOut, "openwaf:", err)
		return 1
	}
	return 0
}

func serve(ctx context.Context, cfg *config.Config, _ []string, _, errOut io.Writer) error {
	slog.SetDefault(slog.New(slog.NewTextHandler(errOut, nil)))
	p, err := proxy.New(cfg, time.Now)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr: cfg.Listen, Handler: p,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	background := make(chan struct{})
	go func() { p.Run(ctx); close(background) }()

	failed := make(chan error, 1)
	go func() {
		if cfg.TLS.Cert != "" {
			failed <- srv.ListenAndServeTLS(cfg.TLS.Cert, cfg.TLS.Key)
		} else {
			failed <- srv.ListenAndServe()
		}
	}()
	slog.Info("listening", "address", cfg.Listen, "app", cfg.UpstreamURL().Redacted(), "backstop", cfg.Backstop.Mode)

	select {
	case err = <-failed:
	case <-ctx.Done():
		slog.Info("shutting down")
		grace, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		if srv.Shutdown(grace) != nil {
			srv.Close() // long-lived streams don't get to hold up a restart
		}
	}
	cancel()
	<-background
	return errors.Join(err, p.Close())
}

func check(_ context.Context, cfg *config.Config, _ []string, out, _ io.Writer) error {
	s := policy.NewStore(filepath.Join(cfg.DataDir, "policy", "current.json"))
	if err := s.Reload(); err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	fmt.Fprintf(out, "Configuration and policy are fine (policy version %d).\n", s.Current().Version)
	return nil
}

var actions = map[string]string{
	"pass": "let through", "block": "refused, client is blocked", "strict": "refused, looked wrong from a client under suspicion",
	"slow": "refused, too many requests from a client under suspicion", "decoy": "opened bait, so the client is now under suspicion or blocked", "timeout": "refused, the upload stalled",
	"baseline": "refused, unlike normal use of this app", "busy": "refused for now, too many uploads at once", "error": "not answered, an error occurred",
}

func describe(reason string) string {
	switch path, isDecoy := strings.CutPrefix(reason, "decoy:"); {
	case isDecoy:
		return "opened the decoy path " + path
	case reason == "decoy-cookie":
		return "changed the decoy cookie"
	case reason == "backstop":
		return "matched known attack patterns"
	case reason == "baseline":
		return "sent something this app doesn't normally get"
	case reason == "too-fast":
		return "went over 60 requests a minute"
	case reason == "internal-error":
		return "a check failed inside openwaf"
	}
	return reason
}

var misfits = map[string]string{
	"type": "isn't the kind of value normally found there", "characters": "has characters not normally found there",
	"length": "is longer than normal", "negative": "is negative, which is not normal", "structure": "is a list or object, not a single value", "unknown": "is a parameter this page doesn't normally get",
}

func mismatch(m policy.Mismatch) string {
	route, field, _ := strings.Cut(m.Rule, "|")
	if m.Kind == "pattern" {
		return fmt.Sprintf("looks like an attack under way, temporary rule %s [%s]", field, m.Mode)
	}
	what := "field " + field
	switch field {
	case "path":
		what = "part of the address"
	case "params":
		what = "something"
	case "body":
		return fmt.Sprintf("the body could not be read (%s) on %s [%s]", strings.ReplaceAll(m.Kind, "_", " "), route, m.Mode)
	}
	return fmt.Sprintf("%s on %s %s [%s]", what, route, misfits[m.Kind], m.Mode)
}

func explain(_ context.Context, cfg *config.Config, args []string, out, _ io.Writer) error {
	if len(args) != 1 {
		return errors.New("explain needs one reference, such as the one on a block page")
	}
	e, err := events.Find(filepath.Join(cfg.DataDir, "events"), args[0])
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintf(w, "Reference\t%s\n", e.Ref)
	fmt.Fprintf(w, "Time\t%s\n", e.T.UTC().Format("2 Jan 2006 15:04:05 UTC"))
	fmt.Fprintf(w, "Request\t%s %s\n", e.Method, e.Route)
	fmt.Fprintf(w, "Result\t%s (%d)\n", actions[e.Action], e.Status)
	fmt.Fprintf(w, "Client\t%s, stage %d, established: %t\n", e.Client, max(e.Stage, e.After), e.Est)
	if e.Addr != e.Client {
		fmt.Fprintf(w, "Address\t%s\n", e.Addr)
	}
	for _, r := range e.Reasons {
		fmt.Fprintf(w, "Reason\t%s\n", describe(r))
	}
	for _, m := range e.Mis {
		fmt.Fprintf(w, "Unusual\t%s\n", mismatch(m))
	}
	for _, r := range e.Rules {
		fmt.Fprintf(w, "Attack rule\t%d\n", r)
	}
	for _, a := range e.Amb {
		fmt.Fprintf(w, "Oddity\t%s\n", strings.ReplaceAll(a, "_", " "))
	}
	return w.Flush()
}

func client(_ context.Context, cfg *config.Config, args []string, out, errOut io.Writer) error {
	dir := filepath.Join(cfg.DataDir, "control")
	switch {
	case len(args) == 1 && args[0] == "show":
		if _, err := control.Send(dir, control.Request{Op: "sync"}, 3*time.Second); err != nil {
			fmt.Fprintln(errOut, "openwaf: the proxy didn't answer, so this may be out of date")
		}
		list, err := clients.ReadSnapshot(filepath.Join(cfg.DataDir, "clients.json"), time.Now())
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "CLIENT\tKIND\tSTAGE\tUNTIL\tLAST REASON")
		n := 0
		for _, c := range list {
			if c.Stage == 0 {
				continue
			}
			n++
			until, why := "-", "-"
			if !c.Until.IsZero() {
				until = c.Until.Local().Format("2 Jan 15:04")
			}
			if len(c.Reasons) > 0 {
				why = describe(c.Reasons[len(c.Reasons)-1])
			}
			fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\n", c.Key, c.Kind, c.Stage, until, why)
		}
		w.Flush()
		fmt.Fprintf(out, "%d of %d known clients are under suspicion.\n", n, len(list))
		return nil
	case len(args) == 2 && args[0] == "unblock":
		res, err := control.Send(dir, control.Request{Op: "unblock", Key: args[1]}, 3*time.Second)
		if err != nil {
			return err
		}
		if !res.OK {
			return errors.New(res.Error)
		}
		fmt.Fprintf(out, "Released %s.\n", args[1])
		return nil
	}
	return errors.New("use: openwaf client show, or openwaf client unblock <id>")
}
