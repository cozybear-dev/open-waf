// Package analyst has an AI look over what the firewall has seen and propose
// changes. The AI gets a written brief and gives a written answer. It has no
// tools, and what it proposes is tested by the tuner like any other idea.
package analyst

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"openwaf/internal/config"
	"openwaf/internal/control"
	"openwaf/internal/tuner"
)

const (
	proposeWait = 5 * time.Second
	keepEntries = 400
)

// Desk is where the analyst gets the report and hands in proposals.
type Desk interface {
	Report(context.Context) (*tuner.Report, error)
	Propose(context.Context, []tuner.Proposal) ([]string, error)
	Books(context.Context) (*Books, error)
	Record(context.Context, Entry) error
	Close() error
}

// Entry is one run in the books.
type Entry struct {
	At        time.Time `json:"at"`
	With      string    `json:"with"`
	Rounds    int       `json:"rounds,omitempty"`
	Lookups   int       `json:"lookups,omitempty"`
	Proposals int       `json:"proposals,omitempty"`
	Answers   []string  `json:"answers,omitempty"` // what the tuner said to each
	In        int       `json:"in,omitempty"`      // tokens
	Out       int       `json:"out,omitempty"`
	USD       float64   `json:"usd,omitempty"`
	Held      []string  `json:"held,omitempty"` // what was waiting for the operator then
	Summary   string    `json:"summary,omitempty"`
	Error     string    `json:"error,omitempty"`
}

// Books keep track of runs and spending.
type Books struct {
	Entries []Entry `json:"entries"`
	Budget  float64 `json:"budget,omitempty"` // dollars a month, from the configuration
}

// put adds a run, or updates it if it is in the books already.
func (b *Books) put(e Entry) {
	if n := len(b.Entries); n > 0 && b.Entries[n-1].At.Equal(e.At) {
		b.Entries[n-1] = e
		return
	}
	b.Entries = append(b.Entries, e)
	b.Entries = b.Entries[max(0, len(b.Entries)-keepEntries):]
}

// Month is what the calendar month of a moment has cost so far.
func (b *Books) Month(now time.Time) (usd float64) {
	for _, e := range b.Entries {
		if e.At.UTC().Year() == now.UTC().Year() && e.At.UTC().Month() == now.UTC().Month() {
			usd += e.USD
		}
	}
	return usd
}

// Local is a desk on the machine that has the data.
type Local struct{ Cfg *config.Config }

func (l *Local) booksPath() string { return filepath.Join(l.Cfg.DataDir, "analyst.json") }

func (l *Local) Report(context.Context) (*tuner.Report, error) {
	b, err := os.ReadFile(tuner.ReportPath(l.Cfg))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errors.New("there is no report yet; the tuner writes one each time it runs")
	}
	if err != nil {
		return nil, err
	}
	r := &tuner.Report{}
	return r, json.Unmarshal(b, r)
}

func (l *Local) Propose(_ context.Context, ps []tuner.Proposal) ([]string, error) {
	data, err := json.Marshal(ps)
	if err != nil {
		return nil, err
	}
	res, err := control.Send(tuner.ControlDir(l.Cfg), control.Request{Op: "propose", Data: data}, proposeWait)
	if err == nil && !res.OK {
		err = errors.New(res.Error)
	}
	if err != nil {
		return nil, fmt.Errorf("the tuner didn't take the proposals: %w", err)
	}
	var out []string
	return out, json.Unmarshal(res.Data, &out)
}

func (l *Local) Books(context.Context) (*Books, error) {
	b := &Books{Budget: l.Cfg.Tuner.MonthlyBudgetUSD}
	raw, err := os.ReadFile(l.booksPath())
	if errors.Is(err, fs.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return nil, err
	}
	// Unreadable books must not look as if nothing was spent.
	err = json.Unmarshal(raw, b)
	b.Budget = l.Cfg.Tuner.MonthlyBudgetUSD
	return b, err
}

func (l *Local) Record(ctx context.Context, e Entry) error {
	b, err := l.Books(ctx)
	if err != nil {
		return err
	}
	b.put(e)
	raw, err := json.Marshal(b)
	if err == nil {
		err = os.WriteFile(l.booksPath()+".tmp", raw, 0o600)
	}
	if err == nil {
		err = os.Rename(l.booksPath()+".tmp", l.booksPath())
	}
	return err
}

func (l *Local) Close() error { return nil }

// request and reply are the lines exchanged with a desk elsewhere.
type request struct {
	Op   string          `json:"op"`
	Data json.RawMessage `json:"data,omitempty"`
}

type reply struct {
	Data  json.RawMessage `json:"data,omitempty"`
	Error string          `json:"error,omitempty"`
}

// Serve answers a remote analyst, one line at a time, until in ends.
func Serve(ctx context.Context, d Desk, in io.Reader, out io.Writer) error {
	lines := bufio.NewScanner(in)
	lines.Buffer(nil, 4<<20)
	enc := json.NewEncoder(out)
	for lines.Scan() {
		var q request
		var v any
		err := json.Unmarshal(lines.Bytes(), &q)
		if err == nil {
			switch q.Op {
			case "report":
				v, err = d.Report(ctx)
			case "books":
				v, err = d.Books(ctx)
			case "propose":
				var ps []tuner.Proposal
				if err = json.Unmarshal(q.Data, &ps); err == nil {
					v, err = d.Propose(ctx, ps)
				}
			case "record":
				var e Entry
				if err = json.Unmarshal(q.Data, &e); err == nil {
					err = d.Record(ctx, e)
				}
			default:
				err = fmt.Errorf("unknown request %q", q.Op)
			}
		}
		var a reply
		if err != nil {
			a.Error = err.Error()
		} else {
			a.Data, _ = json.Marshal(v)
		}
		if err := enc.Encode(a); err != nil {
			return err
		}
	}
	return lines.Err()
}

// remote is a desk reached through a command, such as docker compose exec.
type remote struct {
	mu     sync.Mutex
	in     *bufio.Reader
	out    io.Writer
	stop   func() error
	reason func() string // what the command had to say
}

func newRemote(in io.Reader, out io.Writer, stop func() error) *remote {
	return &remote{in: bufio.NewReaderSize(in, 1<<16), out: out, stop: stop, reason: func() string { return "" }}
}

// Remote starts a command that runs "openwaf desk" where the data is.
func Remote(ctx context.Context, args []string) (Desk, error) {
	if len(args) == 0 {
		return nil, errors.New("no command given")
	}
	cmd := exec.CommandContext(ctx, args[0], append(args[1:len(args):len(args)], "desk")...)
	cmd.WaitDelay = 2 * time.Second
	said := &tail{}
	cmd.Stderr = said
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("could not start %s: %w", args[0], err)
	}
	var once sync.Once
	stop := func() error {
		once.Do(func() { in.Close(); cmd.Wait() })
		return nil
	}
	r := newRemote(out, in, stop)
	r.reason = func() string { stop(); return said.String() }
	return r, nil
}

func (r *remote) ask(op string, data, into any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	q := request{Op: op}
	if data != nil {
		q.Data, _ = json.Marshal(data)
	}
	line, _ := json.Marshal(q)
	_, err := r.out.Write(append(line, '\n'))
	var got []byte
	if err == nil {
		got, err = r.in.ReadBytes('\n')
	}
	var a reply
	if err == nil {
		err = json.Unmarshal(got, &a)
	}
	if err != nil {
		if why := r.reason(); why != "" {
			return fmt.Errorf("the other side stopped: %s", why)
		}
		return fmt.Errorf("the other side stopped: %w", err)
	}
	if a.Error != "" {
		return errors.New(a.Error)
	}
	if into == nil {
		return nil
	}
	return json.Unmarshal(a.Data, into)
}

func (r *remote) Report(context.Context) (*tuner.Report, error) {
	out := &tuner.Report{}
	return out, r.ask("report", nil, out)
}
func (r *remote) Propose(_ context.Context, ps []tuner.Proposal) (out []string, err error) {
	return out, r.ask("propose", ps, &out)
}
func (r *remote) Books(context.Context) (*Books, error) {
	out := &Books{}
	return out, r.ask("books", nil, out)
}
func (r *remote) Record(_ context.Context, e Entry) error { return r.ask("record", e, nil) }
func (r *remote) Close() error                            { return r.stop() }

// tail keeps the last thing a program said.
type tail struct {
	mu sync.Mutex
	b  []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > 2000 {
		t.b = bytes.Clone(t.b[len(t.b)-2000:])
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(string(t.b))
}
