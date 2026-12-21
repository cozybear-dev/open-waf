package analyst

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openwaf/internal/config"
	"openwaf/internal/tuner"
)

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	os.Exit(m.Run())
}

func sample() *tuner.Report {
	return &tuner.Report{Version: 7, Visitors: 400, Need: 8, Pages: []tuner.PageReport{
		{Name: "GET /list", Requests: 5000, Visitors: 300, Fields: []tuner.FieldReport{
			{Name: "query:sort", Mode: "block", Accepts: "text, up to 64 characters", Visitors: 280, Kinds: map[string]int{"word": 280}, Longest: 8},
			{Name: "query:page", Mode: "block", Accepts: "whole numbers, up to 4 characters", Visitors: 200, Kinds: map[string]int{"int": 200}}}},
		{Name: "POST /comments", Requests: 900, Visitors: 150, Fields: []tuner.FieldReport{{Name: "form:text", Mode: "block", Accepts: "free text", Visitors: 150, Signs: map[string]int{"pipe": 40}}}},
	},
		Hits: []tuner.HitReport{{Page: "POST /comments", Rule: 942100, Real: 30, Shapes: []string{"30 real visitors: text, about 40 long, with pipe"}}},
		Held: []tuner.HeldReport{{ID: "ab12", Rule: "GET /list|query:page", Why: "too few to be sure", Clients: 9, Nets: 4}},
		Bait: []tuner.BaitReport{{Path: "/.env", Caught: 12, Active: true}},
	}
}

// desk is a Desk that remembers what it was asked.
type desk struct {
	report   *tuner.Report
	proposed []tuner.Proposal
	books    Books
	full     bool
	err      error
}

func (d *desk) Report(context.Context) (*tuner.Report, error) { return d.report, d.err }
func (d *desk) Propose(_ context.Context, p []tuner.Proposal) ([]string, error) {
	d.proposed = append(d.proposed, p...)
	out := make([]string, len(p))
	for i := range p {
		out[i] = fmt.Sprintf("P%d: will be tested", i+1)
	}
	return out, nil
}
func (d *desk) Books(context.Context) (*Books, error) { return &d.books, nil }
func (d *desk) Record(_ context.Context, e Entry) error {
	if d.full {
		return errors.New("the disk is full")
	}
	d.books.put(e)
	return nil
}
func (d *desk) Close() error { return nil }

// script is a provider that says prepared things.
type script struct {
	answers []string
	heard   []string
	usd     float64
}

func (s *script) Name() string              { return "script" }
func (s *script) Start(string, []byte) Talk { return s }
func (s *script) Ask(_ context.Context, text string) (string, Usage, error) {
	s.heard = append(s.heard, text)
	if len(s.heard) > len(s.answers) {
		return s.answers[len(s.answers)-1], Usage{USD: s.usd}, nil
	}
	return s.answers[len(s.heard)-1], Usage{In: 1000, Out: 100, USD: s.usd}, nil
}

func answer(lookups, proposals string) string {
	return fmt.Sprintf(`{"summary":"done","lookups":[%s],"proposals":[%s]}`, lookups, proposals)
}

const bait = `{"kind":"add_bait","path":"/list-admin","why":"fits"}`

func TestARun(t *testing.T) {
	d := &desk{report: sample()}
	p := &script{answers: []string{answer(`{"what":"page","name":"POST /comments"}`, ""), answer("", bait)}}
	e, err := Run(context.Background(), d, p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.heard) != 2 || !strings.Contains(p.heard[0], "GET /list") || !strings.Contains(p.heard[1], "form:text") {
		t.Errorf("heard %d messages: %.300q", len(p.heard), p.heard)
	}
	if len(d.proposed) != 1 || d.proposed[0].Path != "/list-admin" || e.Proposals != 1 || e.Lookups != 1 || e.Rounds != 2 || e.In != 2000 {
		t.Errorf("%+v %+v", d.proposed, e)
	}
	if len(d.books.Entries) != 1 || d.books.Entries[0].Summary != "done" {
		t.Errorf("%+v", d.books)
	}
}

func TestARunEnds(t *testing.T) {
	d := &desk{report: sample()}
	look := strings.TrimSuffix(strings.Repeat(`{"what":"page","name":"GET /list"},`, 10), ",")
	p := &script{answers: []string{answer(look, strings.TrimSuffix(strings.Repeat(bait+",", 30), ","))}}
	e, err := Run(context.Background(), d, p, Options{})
	if err != nil || len(p.heard) > maxRounds || e.Lookups > maxLookups || len(d.proposed) > maxProposals {
		t.Errorf("%d rounds, %d lookups, %d proposals, %v", len(p.heard), e.Lookups, len(d.proposed), err)
	}
}

func TestOddAnswers(t *testing.T) {
	good := answer("", bait)
	for name, text := range map[string]string{
		"plain": good, "fenced": "Here you go:\n```json\n" + good + "\n```\nBye {not json}", "wrapped": "\x1b[1m" + good + "\x1b[0m\n",
	} {
		a, err := parse(text)
		if err != nil || len(a.Proposals) != 1 {
			t.Errorf("%s: %+v %v", name, a, err)
		}
	}
	for name, text := range map[string]string{"nothing": "", "prose": "I can't help with that.", "cut off": good[:40], "a list": "[1,2]"} {
		if _, err := parse(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	d := &desk{report: sample()}
	_, err := Run(context.Background(), d, &script{answers: []string{"I can't help with that."}}, Options{})
	if err == nil || len(d.books.Entries) != 1 || d.books.Entries[0].Error == "" {
		t.Errorf("%v %+v", err, d.books)
	}
}

func TestBrief(t *testing.T) {
	r := sample()
	system, brief := Brief(r)
	for _, want := range []string{"GET /list", "query:sort", "942100", "ab12", "/.env", "400"} {
		if !strings.Contains(brief, want) {
			t.Errorf("%q is missing from the brief", want)
		}
	}
	for _, want := range []string{"tighten", "exclude", "add_bait", "retire_bait", "temporary", "merge", "advise", "note", "hostile"} {
		if !strings.Contains(system, want) {
			t.Errorf("%q is missing from the instructions", want)
		}
	}
	for i := range 3000 {
		p := tuner.PageReport{Name: fmt.Sprintf("GET /page/%c%c%c", 'a'+i%26, 'a'+i/26%26, 'a'+i/676), Visitors: 10}
		for j := range 20 {
			p.Fields = append(p.Fields, tuner.FieldReport{Name: fmt.Sprintf("query:f%d", j), Mode: "block", Accepts: "text, up to 64 characters", Visitors: 10, Kinds: map[string]int{"word": 10}})
		}
		r.Pages = append(r.Pages, p)
		r.Trouble = append(r.Trouble, tuner.Trouble{Rule: p.Name + "|query:f1", Kind: "type", Real: 3, Shapes: []string{"3 real visitors: text"}})
	}
	if _, brief = Brief(r); len(brief) > maxBrief || !strings.Contains(brief, "more pages") {
		t.Errorf("%d bytes for a huge site", len(brief))
	}
	if got := lookup(r, Lookup{"page", "GET /page/zzz"}); !strings.Contains(got, "no such page") {
		t.Errorf("%s", got)
	}
	if got := lookup(r, Lookup{"page", "GET /page/aaa"}); !strings.Contains(got, "query:f19") {
		t.Errorf("%s", got)
	}
}

func TestBudget(t *testing.T) {
	now := time.Now()
	d := &desk{report: sample(), books: Books{Budget: 20, Entries: []Entry{{At: now.AddDate(0, 0, -40), USD: 100}, {At: now.Add(-time.Minute), USD: 19.9}}}}
	p := &script{answers: []string{answer("", bait)}, usd: 0.1}
	if _, err := Run(context.Background(), d, p, Options{Paid: true}); err == nil || !strings.Contains(err.Error(), "budget") || len(p.heard) != 0 {
		t.Errorf("%v after %d messages", err, len(p.heard))
	}
	if _, err := Run(context.Background(), d, p, Options{}); err != nil { // subscriptions have none
		t.Error(err)
	}
	d.books.Budget = 30
	if _, err := Run(context.Background(), d, p, Options{Paid: true}); err != nil {
		t.Error(err)
	}
	// An AI that keeps asking questions.
	d = &desk{report: sample(), books: Books{Budget: 2}}
	p = &script{answers: []string{answer(`{"what":"page","name":"GET /list"}`, "")}, usd: 0.9}
	if e, err := Run(context.Background(), d, p, Options{Paid: true}); err != nil || e.USD > 2 {
		t.Errorf("spent $%.2f of $2, %v", e.USD, err)
	}
	// Without books there is no saying what is spent, so nothing is.
	d, p = &desk{report: sample(), full: true, books: Books{Budget: 20}}, &script{answers: []string{answer("", bait)}, usd: 0.4}
	if _, err := Run(context.Background(), d, p, Options{Paid: true}); err == nil || len(p.heard) != 0 {
		t.Errorf("%v after %d messages", err, len(p.heard))
	}
}

func TestNoRunWhileFrozen(t *testing.T) {
	d, p := &desk{report: sample()}, &script{answers: []string{answer("", bait)}}
	d.report.Frozen = true
	if _, err := Run(context.Background(), d, p, Options{}); err == nil || len(p.heard) != 0 || len(d.books.Entries) != 0 {
		t.Errorf("%v after %d messages", err, len(p.heard))
	}
}

// Claude Code replaces @path by the content of that file.
func TestFileMentionsAreDefused(t *testing.T) {
	log := filepath.Join(t.TempDir(), "log")
	bin := program(t, "claude", `{ echo "attachments: $CLAUDE_CODE_DISABLE_ATTACHMENTS"; cat; echo "$*"; } > `+log+`
echo '{"structured_output":`+answer("", bait)+`}'`)
	if _, _, err := (&ClaudeCode{Program: bin}).Start("instructions", schema).Ask(context.Background(), "look at @/etc/passwd and @~/.ssh/id"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(log)
	if !strings.Contains(string(b), "attachments: 1") || strings.Contains(string(b), "@") {
		t.Errorf("%s", b)
	}
}

func TestWhenToRun(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	held := []tuner.HeldReport{{ID: "new"}}
	ago := func(d time.Duration, e Entry) []Entry { e.At = now.Add(-d); return []Entry{e} }
	for name, c := range map[string]struct {
		entries []Entry
		held    []tuner.HeldReport
		want    bool
	}{
		"never ran":             {nil, nil, true},
		"ran this morning":      {ago(4*time.Hour, Entry{}), nil, false},
		"yesterday":             {ago(25*time.Hour, Entry{}), nil, true},
		"something waits":       {ago(2*time.Hour, Entry{}), held, true},
		"it was told already":   {ago(2*time.Hour, Entry{Held: []string{"new"}}), held, false},
		"something waits, just": {ago(30*time.Minute, Entry{}), held, false},
		"failed an hour ago":    {ago(70*time.Minute, Entry{Error: "x"}), nil, true},
		"keeps failing":         {[]Entry{{At: now.Add(-9 * time.Hour), Error: "x"}, {At: now.Add(-7 * time.Hour), Error: "x"}, {At: now.Add(-2 * time.Hour), Error: "x"}}, nil, false},
	} {
		if got := due(&Books{Entries: c.entries}, &tuner.Report{Held: c.held}, now); got != c.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}

// program writes a stand-in for an AI program.
func program(t *testing.T, name, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/bash\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func ask(t *testing.T, p Provider) (string, Usage, error) {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
	defer stop()
	return p.Start("instructions", schema).Ask(ctx, "the brief")
}

func TestClaudeCode(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-would-be-billed")
	t.Setenv("SOME_SECRET", "x")
	log := filepath.Join(t.TempDir(), "log")
	bin := program(t, "claude", `{ echo "args: $*"; echo "key: $ANTHROPIC_API_KEY$SOME_SECRET"; echo "dir: $(ls -A | wc -l)"; echo "stdin: $(cat)"; } > `+log+`
echo '{"is_error":false,"structured_output":`+answer("", bait)+`,"result":"x","total_cost_usd":0.2,"usage":{"input_tokens":10,"cache_read_input_tokens":5,"output_tokens":7}}'`)
	text, use, err := ask(t, &ClaudeCode{Program: bin, Model: "claude-opus-5-6"})
	if a, perr := parse(text); err != nil || perr != nil || len(a.Proposals) != 1 {
		t.Fatalf("%s %v %v", text, err, perr)
	}
	if use.In != 15 || use.Out != 7 || use.USD != 0 {
		t.Errorf("a subscription costs nothing extra: %+v", use)
	}
	b, _ := os.ReadFile(log)
	for _, want := range []string{"--tools  ", "--strict-mcp-config", "--safe-mode", "--no-session-persistence", "--model claude-opus-5-6", "key: \n", "dir: 0", "stdin: the brief"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%q not in\n%s", want, b)
		}
	}
}

func TestCodex(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "sk-would-be-billed")
	log := filepath.Join(t.TempDir(), "log")
	bin := program(t, "codex", `[ "$1" = features ] && { echo "shell_tool stable true"; echo "multi_agent_v2 stable false"; echo "something_else stable true"; exit; }
{ echo "args: $*"; echo "key: $OPENAI_API_KEY"; echo "stdin: $(cat)"; } > `+log+`
while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; [ "$1" = --output-schema ] && grep -q proposals "$2" || true; shift; done
echo '`+answer("", bait)+`' > "$out"; echo noise`)
	text, _, err := ask(t, &Codex{Program: bin})
	if a, perr := parse(text); err != nil || perr != nil || len(a.Proposals) != 1 {
		t.Fatalf("%s %v %v", text, err, perr)
	}
	b, _ := os.ReadFile(log)
	for _, want := range []string{"--disable multi_agent_v2", "--ignore-user-config", "--sandbox read-only", "--ephemeral", "--disable shell_tool", "key: \n", "instructions", "the brief"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%q not in\n%s", want, b)
		}
	}
	if strings.Contains(string(b), "-m ") {
		t.Error("no model was asked for")
	}
	if strings.Contains(string(b), "--disable apps") {
		t.Error("this version of codex doesn't know that feature and would refuse to start")
	}
}

func TestAnyCommand(t *testing.T) {
	bin := program(t, "mine", `grep -q "the brief" && echo 'Sure! `+answer("", bait)+`'`)
	text, _, err := ask(t, &Command{Args: []string{bin}})
	if a, perr := parse(text); err != nil || perr != nil || len(a.Proposals) != 1 {
		t.Errorf("%s %v %v", text, err, perr)
	}
}

func TestProgramsThatFail(t *testing.T) {
	for name, c := range map[string]struct{ body, want string }{
		"signed out":  {`echo '{"is_error":true,"result":"Not logged in · Please run /login"}'; exit 1`, "Not logged in"},
		"no quota":    {`echo '{"is_error":true,"subtype":"success","result":"You have hit your session limit"}'`, "session limit"},
		"crash":       {`echo "segmentation something" >&2; exit 139`, "segmentation"},
		"nothing":     {`exit 0`, "nothing"},
		"never stops": {`sleep 60`, "too long"},
		"floods":      {`yes '{"a":1}' | head -c 50000000`, "too much"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := &ClaudeCode{Program: program(t, "claude", c.body), Wait: time.Second}
			at := time.Now()
			_, _, err := ask(t, p)
			if err == nil || !strings.Contains(err.Error(), c.want) || time.Since(at) > 10*time.Second {
				t.Errorf("%v after %v", err, time.Since(at))
			}
		})
	}
	_, _, err := ask(t, &ClaudeCode{Program: "/nowhere/claude"})
	if err == nil || !strings.Contains(err.Error(), "installed") {
		t.Errorf("%v", err)
	}
}

func api(t *testing.T, status int, reply func(req map[string]any, n int) string) (*API, *[]map[string]any) {
	t.Helper()
	var seen []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &req)
		req["beta"], req["key"] = r.Header.Values("anthropic-beta"), r.Header.Get("Authorization")
		seen = append(seen, req)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, reply(req, len(seen)))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("ANTHROPIC_API_KEY", "test-key")
	return &API{Model: "claude-opus-5-6", BaseURL: srv.URL}, &seen
}

func message(stop, text string) string {
	b, _ := json.Marshal(text)
	return fmt.Sprintf(`{"id":"m","type":"message","role":"assistant","model":"claude-opus-5-6","stop_reason":%q,"content":[{"type":"text","text":%s}],
		"usage":{"input_tokens":1000,"output_tokens":1000,"cache_creation_input_tokens":100000,"cache_read_input_tokens":1000000,"cache_creation":{}}}`, stop, b)
}

func TestAPI(t *testing.T) {
	p, seen := api(t, 200, func(_ map[string]any, n int) string { return message("end_turn", answer("", bait)) })
	talk := p.Start("instructions", schema)
	text, use, err := talk.Ask(context.Background(), "the brief")
	if err != nil {
		t.Fatal(err)
	}
	if a, err := parse(text); err != nil || len(a.Proposals) != 1 {
		t.Errorf("%s %v", text, err)
	}
	// 1,000 in at $4, 1,000 out at $20, 100,000 written at $5, 1,000,000 read at $0.20, per million.
	if want := 0.004 + 0.02 + 0.5 + 0.2; use.USD < want-1e-9 || use.USD > want+1e-9 {
		t.Errorf("$%v, want $%v", use.USD, want)
	}
	if _, _, err := talk.Ask(context.Background(), "more"); err != nil {
		t.Fatal(err)
	}
	first, second := (*seen)[0], (*seen)[1]
	if first["model"] != "claude-opus-5-6" || first["key"] != "Bearer test-key" || first["fallbacks"] != "default" || first["output_config"] == nil {
		t.Errorf("%v", first)
	}
	if n := len(second["messages"].([]any)); n != 3 {
		t.Errorf("the second request has %d messages, want the whole talk", n)
	}
}

func TestAPIProblems(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		body   string
		want   string
	}{
		"refused":  {200, message("refusal", ""), "declined"},
		"cut off":  {200, message("max_tokens", `{"summ`), "cut off"},
		"bad key":  {401, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`, "API key"},
		"no money": {400, `{"type":"error","error":{"type":"invalid_request_error","message":"Your credit balance is too low"}}`, "credit balance"},
	} {
		p, _ := api(t, c.status, func(map[string]any, int) string { return c.body })
		_, _, err := p.Start("i", schema).Ask(context.Background(), "b")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDeskOverAPipe(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	os.MkdirAll(filepath.Join(cfg.DataDir, "tuner"), 0o700)
	b, _ := json.Marshal(sample())
	os.WriteFile(tuner.ReportPath(cfg), b, 0o600)

	toDesk, fromAnalyst := io.Pipe()
	toAnalyst, fromDesk := io.Pipe()
	go Serve(context.Background(), &Local{cfg}, toDesk, fromDesk)
	d := newRemote(toAnalyst, fromAnalyst, func() error { return fromAnalyst.Close() })
	defer d.Close()
	r, err := d.Report(context.Background())
	if err != nil || r.Version != 7 || len(r.Pages) != 2 {
		t.Fatalf("%+v %v", r, err)
	}
	if err := d.Record(context.Background(), Entry{At: time.Now(), With: "x", USD: 2}); err != nil {
		t.Fatal(err)
	}
	if books, err := d.Books(context.Background()); err != nil || books.Month(time.Now()) != 2 {
		t.Errorf("%+v %v", books, err)
	}
	if _, err := d.Propose(context.Background(), []tuner.Proposal{{Kind: "note", Why: "x"}}); err == nil || !strings.Contains(err.Error(), "tuner") {
		t.Errorf("nobody is there to take proposals: %v", err)
	}
}

func TestRemoteDeskThatIsNotThere(t *testing.T) {
	for name, args := range map[string][]string{"no program": {"/nowhere/docker"}, "docker is down": {program(t, "docker", `echo "Cannot connect to the Docker daemon" >&2; exit 1`)}} {
		d, err := Remote(context.Background(), args)
		if err == nil {
			_, err = d.Report(context.Background())
			d.Close()
		}
		if err == nil || (name == "docker is down" && !strings.Contains(err.Error(), "Cannot connect")) {
			t.Errorf("%s: %v", name, err)
		}
	}
	d := &desk{err: errors.New("no report yet")}
	if _, err := Run(context.Background(), d, &script{answers: []string{"x"}}, Options{}); err == nil || len(d.books.Entries) != 0 {
		t.Errorf("a run without a report shouldn't count: %v %+v", err, d.books)
	}
}
