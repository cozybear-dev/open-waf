package analyst

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strings"
	"time"

	"openwaf/internal/tuner"
)

const (
	maxRounds    = 4
	maxLookups   = 15
	maxProposals = 20
	runEvery     = 24 * time.Hour
	runAtMost    = time.Hour
	lookEvery    = 10 * time.Minute
	reserveUSD   = 0.50 // more than a run normally costs
)

// Lookup is a question about the report.
type Lookup struct {
	What string `json:"what"`
	Name string `json:"name"`
}

// Answer is what the AI has to send back.
type Answer struct {
	Summary   string           `json:"summary"`
	Lookups   []Lookup         `json:"lookups"`
	Proposals []tuner.Proposal `json:"proposals"`
}

// schema describes an Answer. Every property is required, since some services
// insist on it; what doesn't apply stays empty.
var schema = []byte(`{"type":"object","additionalProperties":false,"required":["summary","lookups","proposals"],"properties":{
"summary":{"type":"string"},
"lookups":{"type":"array","items":{"type":"object","additionalProperties":false,"required":["what","name"],"properties":{"what":{"type":"string","enum":["page","rule"]},"name":{"type":"string"}}}},
"proposals":{"type":"array","items":{"type":"object","additionalProperties":false,
"required":["kind","rule","types","max_len","page","attack_rule","field","signs","min_len","days","path","held","verdict","why"],"properties":{
"kind":{"type":"string","enum":["tighten","exclude","add_bait","retire_bait","temporary","merge","advise","note"]},
"rule":{"type":"string"},"types":{"type":"array","items":{"type":"string"}},"max_len":{"type":"integer"},"page":{"type":"string"},"attack_rule":{"type":"integer"},
"field":{"type":"string"},"signs":{"type":"array","items":{"type":"string"}},"min_len":{"type":"integer"},"days":{"type":"integer"},"path":{"type":"string"},
"held":{"type":"string"},"verdict":{"type":"string","enum":["","accept","dismiss","unsure"]},"why":{"type":"string"}}}}}}`)

// Usage is what a message took.
type Usage struct {
	In, Out int
	USD     float64
}

// Provider reaches an AI.
type Provider interface {
	Name() string
	Start(system string, schema []byte) Talk
}

// Talk is one conversation.
type Talk interface {
	Ask(ctx context.Context, text string) (string, Usage, error)
}

type Options struct {
	Paid bool // runs cost money, so the budget counts
}

// parse finds the answer in what an AI wrote, which may have words around it.
func parse(text string) (*Answer, error) {
	for at := 0; ; at++ {
		i := strings.IndexByte(text[at:], '{')
		if i < 0 {
			break
		}
		at += i
		var raw map[string]json.RawMessage
		if json.NewDecoder(strings.NewReader(text[at:])).Decode(&raw) != nil || raw["proposals"] == nil || raw["summary"] == nil {
			continue
		}
		a := &Answer{}
		if err := json.NewDecoder(strings.NewReader(text[at:])).Decode(a); err != nil {
			return nil, fmt.Errorf("the answer doesn't have the agreed form: %w", err)
		}
		return a, nil
	}
	return nil, fmt.Errorf("the AI didn't answer in the agreed form; it said %q", short(text, 200))
}

func short(s string, n int) string { return tuner.Clean(strings.Join(strings.Fields(s), " "), n) }

// Run has the AI look at the report once.
func Run(ctx context.Context, d Desk, p Provider, o Options) (Entry, error) {
	e := Entry{At: time.Now().UTC(), With: p.Name()}
	report, err := d.Report(ctx)
	if err != nil {
		return e, err
	}
	if report.Frozen {
		return e, errors.New("you have stopped all changes, so there is nothing to ask")
	}
	left := math.Inf(1)
	if o.Paid {
		books, err := d.Books(ctx)
		if err != nil {
			return e, fmt.Errorf("the books are unreadable, so spending can't be checked: %w", err)
		}
		spent := books.Month(e.At)
		if left = books.Budget - spent; left < reserveUSD {
			return e, fmt.Errorf("$%.2f of this month's budget of $%.2f is spent", spent, books.Budget)
		}
	}
	for _, h := range report.Held {
		e.Held = append(e.Held, h.ID)
	}
	// Into the books first. Whatever happens next, this run counts.
	e.Error = "it didn't finish"
	if err := d.Record(ctx, e); err != nil {
		return e, fmt.Errorf("the run can't be recorded, so it doesn't take place: %w", err)
	}
	err = converse(ctx, d, p, report, left, &e)
	if e.Error = ""; err != nil {
		e.Error = short(err.Error(), 300)
	}
	return e, errors.Join(err, d.Record(ctx, e))
}

func converse(ctx context.Context, d Desk, p Provider, report *tuner.Report, left float64, e *Entry) error {
	system, text := Brief(report)
	talk := p.Start(system, schema)
	for e.Rounds < maxRounds {
		if e.Rounds > 0 && e.USD+reserveUSD > left {
			return nil // the rest of the budget may not cover another round
		}
		e.Rounds++
		raw, use, err := talk.Ask(ctx, text)
		e.In, e.Out, e.USD = e.In+use.In, e.Out+use.Out, e.USD+use.USD
		if err != nil {
			return err
		}
		if err := d.Record(ctx, *e); err != nil {
			return err
		}
		a, err := parse(raw)
		if err != nil {
			return err
		}
		if s := short(a.Summary, 500); s != "" {
			e.Summary = s
		}
		var back strings.Builder
		if ps := a.Proposals[:min(len(a.Proposals), maxProposals-e.Proposals)]; len(ps) > 0 {
			said, err := d.Propose(ctx, ps)
			if err != nil {
				return err
			}
			e.Proposals += len(ps)
			e.Answers = append(e.Answers, said...)
			back.WriteString("Your proposals:\n- " + strings.Join(said, "\n- ") + "\n")
		}
		if len(a.Lookups) == 0 || e.Rounds == maxRounds || e.Lookups >= maxLookups {
			return nil
		}
		for _, q := range a.Lookups[:min(len(a.Lookups), maxLookups-e.Lookups)] {
			e.Lookups++
			fmt.Fprintf(&back, "\n%s %s\n%s\n", q.What, short(q.Name, 200), lookup(report, q))
		}
		fmt.Fprintf(&back, "\nYou have %d rounds and %d lookups left. Don't repeat proposals you have made.", maxRounds-e.Rounds, maxLookups-e.Lookups)
		text = back.String()
	}
	return nil
}

// due reports whether it is time for a run.
func due(b *Books, r *tuner.Report, now time.Time) bool {
	n := len(b.Entries)
	if n == 0 {
		return true
	}
	last := b.Entries[n-1]
	since := now.Sub(last.At)
	if last.Error != "" {
		wait := runAtMost
		for i := n - 2; i >= 0 && b.Entries[i].Error != "" && wait < runEvery; i-- {
			wait *= 2
		}
		return since >= min(wait, runEvery)
	}
	if since >= runEvery {
		return true
	}
	return since >= runAtMost && slices.ContainsFunc(r.Held, func(h tuner.HeldReport) bool { return !slices.Contains(last.Held, h.ID) })
}

// Loop runs whenever it is time, until ctx ends. open gets a fresh desk.
func Loop(ctx context.Context, open func() (Desk, error), p Provider, o Options) {
	for {
		if err := turn(ctx, open, p, o); err != nil && ctx.Err() == nil {
			slog.Warn("the AI had no part in tuning this time", "with", p.Name(), "reason", short(err.Error(), 300))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(lookEvery):
		}
	}
}

func turn(ctx context.Context, open func() (Desk, error), p Provider, o Options) error {
	d, err := open()
	if err != nil {
		return err
	}
	defer d.Close()
	books, err := d.Books(ctx)
	if err != nil {
		return err
	}
	report, err := d.Report(ctx)
	if err != nil {
		return err
	}
	if !due(books, report, time.Now()) {
		return nil
	}
	e, err := Run(ctx, d, p, o)
	if err == nil {
		slog.Info("the AI has looked at the report", "with", e.With, "proposals", e.Proposals, "summary", e.Summary)
	}
	return err
}
