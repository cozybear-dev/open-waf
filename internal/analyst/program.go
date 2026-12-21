package analyst

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	programWait = 10 * time.Minute
	maxOutput   = 4 << 20
)

// ClaudeCode asks through the claude program, as its user signed in to it. We
// never see the sign-in.
type ClaudeCode struct {
	Program string
	Model   string
	Wait    time.Duration
}

// Codex does the same with the codex program.
type Codex struct {
	Program string
	Model   string
	Wait    time.Duration
}

// Command asks any program that reads a prompt and prints an answer.
type Command struct {
	Args []string
	Wait time.Duration
}

func (c *ClaudeCode) Name() string { return "claude-code" }
func (c *Codex) Name() string      { return "codex" }
func (c *Command) Name() string    { return "command " + filepath.Base(c.Args[0]) }

// transcript is a conversation with a program that starts anew every time.
type transcript struct {
	turns []string
	send  func(ctx context.Context, prompt string) (string, Usage, error)
}

func (t *transcript) Ask(ctx context.Context, text string) (string, Usage, error) {
	t.turns = append(t.turns, text)
	prompt := t.turns[0]
	for i, s := range t.turns[1:] {
		who := "YOUR ANSWER SO FAR"
		if i%2 == 1 {
			who = "WHAT CAME BACK"
		}
		prompt += "\n\n=== " + who + " ===\n" + s
	}
	// Some programs replace @path by the content of that file, and parts of the
	// prompt were written by others.
	out, use, err := t.send(ctx, strings.ReplaceAll(prompt, "@", "(at)"))
	if err == nil {
		t.turns = append(t.turns, out)
	}
	return out, use, err
}

// The brief was partly written by attackers, so the programs get no way to act:
// no tools, nobody's settings, and an empty folder to run in.

// quiet switches off what claude would otherwise add by itself.
var quiet = []string{"CLAUDE_CODE_DISABLE_ATTACHMENTS=1", "CLAUDE_CODE_DISABLE_AUTO_MEMORY=1", "CLAUDE_CODE_DISABLE_CLAUDE_MDS=1", "CLAUDE_CODE_DISABLE_TERMINAL_TITLE=1"}

func (c *ClaudeCode) Start(system string, schema []byte) Talk {
	args := []string{"-p", "--output-format", "json", "--json-schema", string(schema), "--system-prompt", system,
		"--tools", "", "--strict-mcp-config", "--setting-sources", "", "--safe-mode", "--disable-slash-commands", "--no-session-persistence", "--permission-prompts", "none"}
	if c.Model != "" {
		args = append(args, "--model", c.Model)
	}
	return &transcript{send: func(ctx context.Context, prompt string) (string, Usage, error) {
		out, err := launch(ctx, c.Wait, or(c.Program, "claude"), args, prompt, quiet, false)
		var r struct {
			IsError    bool            `json:"is_error"`
			Result     string          `json:"result"`
			Structured json.RawMessage `json:"structured_output"`
			Usage      struct {
				In     int `json:"input_tokens"`
				Write  int `json:"cache_creation_input_tokens"`
				Read   int `json:"cache_read_input_tokens"`
				Output int `json:"output_tokens"`
			} `json:"usage"`
		}
		if json.Unmarshal(out, &r) != nil {
			if err == nil {
				err = errors.New("claude said nothing that could be understood")
			}
			return "", Usage{}, err
		}
		use := Usage{In: r.Usage.In + r.Usage.Write + r.Usage.Read, Out: r.Usage.Output}
		switch {
		case r.IsError:
			return "", use, fmt.Errorf("claude: %s", short(r.Result, 300))
		case err != nil:
			return "", use, err
		case len(r.Structured) > 0 && string(r.Structured) != "null":
			return string(r.Structured), use, nil
		}
		return r.Result, use, nil
	}}
}

// Everything codex could act with.
var codexOff = []string{"shell_tool", "unified_exec", "apps", "browser_use", "browser_use_external", "computer_use", "in_app_browser",
	"image_generation", "multi_agent", "multi_agent_v2", "plugins", "hooks", "view_image", "tool_suggest"}

func (c *Codex) Start(system string, schema []byte) Talk {
	return &transcript{send: func(ctx context.Context, prompt string) (string, Usage, error) {
		args := []string{"exec", "--ignore-user-config", "--ignore-rules", "--skip-git-repo-check", "--ephemeral", "--sandbox", "read-only",
			"-c", `web_search="disabled"`, "-c", "project_doc_max_bytes=0"}
		known := c.features(ctx)
		for _, f := range codexOff {
			if known == nil || known[f] { // it refuses to start over one it doesn't know
				args = append(args, "--disable", f)
			}
		}
		if c.Model != "" {
			args = append(args, "-m", c.Model)
		}
		// Its two files live outside the folder it runs in.
		dir, err := os.MkdirTemp("", "openwaf-codex-")
		if err != nil {
			return "", Usage{}, err
		}
		defer os.RemoveAll(dir)
		form, answer := filepath.Join(dir, "schema.json"), filepath.Join(dir, "answer.json")
		if err := os.WriteFile(form, schema, 0o600); err != nil {
			return "", Usage{}, err
		}
		args = append(args, "--output-schema", form, "-o", answer, "-")
		if _, err := launch(ctx, c.Wait, or(c.Program, "codex"), args, system+"\n\n"+prompt, nil, false); err != nil {
			return "", Usage{}, err
		}
		b, err := os.ReadFile(answer)
		if errors.Is(err, fs.ErrNotExist) || len(b) == 0 {
			return "", Usage{}, errors.New("codex said nothing")
		}
		return string(b), Usage{}, err
	}}
}

// features asks codex which features it has, without asking any AI.
func (c *Codex) features(ctx context.Context) map[string]bool {
	out, err := launch(ctx, 20*time.Second, or(c.Program, "codex"), []string{"features", "list"}, "", nil, false)
	if err != nil {
		return nil
	}
	known := map[string]bool{}
	for line := range strings.Lines(string(out)) {
		if f := strings.Fields(line); len(f) > 1 {
			known[f[0]] = true
		}
	}
	return known
}

func (c *Command) Start(system string, schema []byte) Talk {
	return &transcript{send: func(ctx context.Context, prompt string) (string, Usage, error) {
		text := system + "\n\nThe JSON object has to follow this schema:\n" + string(schema) + "\n\n" + prompt
		out, err := launch(ctx, c.Wait, c.Args[0], c.Args[1:], text, nil, true)
		return string(out), Usage{}, err
	}}
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// passed lists the settings a signed-in program needs. API keys are not among
// them, since with one of those it would bill the key and not the subscription.
var passed = []string{"HOME", "PATH", "USER", "LOGNAME", "SHELL", "LANG", "LC_ALL", "TERM", "TMPDIR", "TZ",
	"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR",
	"CLAUDE_CONFIG_DIR", "CLAUDE_CODE_OAUTH_TOKEN", "CODEX_HOME",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS"}

func environment(all bool) (out []string) {
	if all {
		return os.Environ()
	}
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); slices.Contains(passed, k) {
			out = append(out, kv)
		}
	}
	return out
}

// flood collects output up to a limit.
type flood struct {
	b    []byte
	stop func()
	over bool
}

func (f *flood) Write(p []byte) (int, error) {
	if len(f.b)+len(p) > maxOutput {
		f.over = true
		f.stop()
		return 0, errors.New("too much")
	}
	f.b = append(f.b, p...)
	return len(p), nil
}

// launch runs a program in an empty folder and returns what it printed.
func launch(ctx context.Context, wait time.Duration, name string, args []string, stdin string, extra []string, allEnv bool) ([]byte, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return nil, fmt.Errorf("the program %s isn't installed here, or not in PATH", name)
	}
	if path, err = filepath.Abs(path); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "openwaf-analyst-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	if wait == 0 {
		wait = programWait
	}
	timed, stop := context.WithTimeout(ctx, wait)
	defer stop()
	cmd := exec.CommandContext(timed, path, args...)
	cmd.Dir, cmd.Env, cmd.Stdin = dir, append(environment(allEnv), extra...), strings.NewReader(stdin)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // so that what it starts can be stopped too
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	out, said := &flood{stop: stop}, &tail{}
	cmd.Stdout, cmd.Stderr = out, said
	err = cmd.Run()
	base := filepath.Base(name)
	switch {
	case out.over:
		return nil, fmt.Errorf("%s printed too much", base)
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case timed.Err() != nil:
		return nil, fmt.Errorf("%s took too long and was stopped after %s", base, wait)
	case err != nil:
		why := said.String()
		if why == "" {
			why = string(out.b)
		}
		return out.b, fmt.Errorf("%s failed (%w): %s", base, err, short(why, 300))
	case len(out.b) == 0:
		return nil, fmt.Errorf("%s said nothing", base)
	}
	return out.b, nil
}
