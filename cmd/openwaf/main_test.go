package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"openwaf/internal/learn"
)

func cli(args ...string) (int, string) {
	var out bytes.Buffer
	code := run(context.Background(), args, &out, &out)
	return code, out.String()
}

func TestCheck(t *testing.T) {
	f := filepath.Join(t.TempDir(), "w.yaml")
	os.WriteFile(f, []byte("upstrem: http://a\n"), 0o600)
	if code, out := cli("check", "-c", f); code != 1 || !strings.Contains(out, "upstrem") {
		t.Fatalf("%d %s", code, out)
	}
	os.WriteFile(f, []byte("upstream: http://a\ndata_dir: "+t.TempDir()+"\n"), 0o600)
	if code, out := cli("check", "-c", f); code != 0 {
		t.Fatalf("%d %s", code, out)
	}
	if code, _ := cli("nonsense"); code != 2 {
		t.Fatalf("unknown command exits %d", code)
	}
}

func TestTunerCommands(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, `<form action="/search"><input name="q"></form>`)
	}))
	defer app.Close()
	data := t.TempDir()
	api := filepath.Join(data, "api.yaml")
	os.WriteFile(api, []byte("openapi: 3.0.0\npaths: {/search: {get: {parameters: [{name: page, in: query, schema: {type: integer}}]}}}\n"), 0o600)
	f := filepath.Join(t.TempDir(), "w.yaml")
	os.WriteFile(f, fmt.Appendf(nil, "upstream: %s\ndata_dir: %s\nopenapi: %s\n", app.URL, data, api), 0o600)

	if code, out := cli("status", "-c", f); code != 0 || !strings.Contains(out, "has not run yet") {
		t.Errorf("status before anything ran: %d %s", code, out)
	}
	if code, out := cli("map", "-c", f); code != 0 || !strings.Contains(out, "2 inputs, 1 of them") {
		t.Fatalf("map: %d %s", code, out)
	}
	ctx, stop := context.WithCancel(context.Background())
	exit := make(chan int, 1)
	go func() { exit <- run(ctx, []string{"tuner", "-c", f}, io.Discard, io.Discard) }()
	defer func() { stop(); <-exit }()

	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"freeze"}, 0, "stay as they are"},
		{[]string{"status"}, 0, "frozen by you"},
		{[]string{"unfreeze"}, 0, "may change"},
		{[]string{"policy", "list"}, 0, "whole numbers"},
		{[]string{"policy", "log"}, 0, "declared in openapi"},
		{[]string{"policy", "pin", "GET", "/search|query:page"}, 0, "Done"},
		{[]string{"policy", "list"}, 0, "pinned"},
		{[]string{"policy", "diff", "1"}, 0, ""},
		{[]string{"policy", "diff", "99"}, 1, "not in the history"},
		{[]string{"policy", "rollback", "99"}, 1, "not in the history"},
		{[]string{"policy", "rollback", "x"}, 1, "number"},
		{[]string{"policy", "accept", "abcd"}, 1, "nothing is waiting"},
		{[]string{"policy", "pin", "GET /x|query:y"}, 1, "no rule"},
		{[]string{"policy"}, 1, "openwaf policy list"},
		{[]string{"status"}, 0, "Rules"},
	} {
		args := append([]string{c.args[0], "-c", f}, c.args[1:]...)
		if code, out := cli(args...); code != c.code || !strings.Contains(out, c.want) {
			t.Errorf("%v: %d %s", c.args, code, out)
		}
	}
}

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func TestWholeProgram(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, "home")
	}))
	defer app.Close()
	addr, data := freePort(t), t.TempDir()
	f := filepath.Join(t.TempDir(), "w.yaml")
	os.WriteFile(f, fmt.Appendf(nil, "listen: %q\nupstream: %s\ndata_dir: %s\n", addr, app.URL, data), 0o600)

	ctx, stop := context.WithCancel(context.Background())
	exit := make(chan int, 1)
	var log bytes.Buffer
	go func() { exit <- run(ctx, []string{"proxy", "-c", f}, &log, &log) }()

	get := func(path string) (int, string) {
		res, err := http.Get("http://" + addr + path)
		if err != nil {
			return 0, ""
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	eventually := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(8 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("timed out: %s", what)
			}
		}
	}
	eventually("start", func() bool { c, _ := get("/"); return c == 200 })
	eventually("decoys active", func() bool { get("/.env"); c, _ := get("/"); return c == 403 })

	_, page := get("/")
	ref := regexp.MustCompile(`OW-[A-Z2-7]{16}`).FindString(page)
	eventually("explain", func() bool {
		code, out := cli("explain", "-c", f, ref)
		return code == 0 && strings.Contains(out, "/.env") && strings.Contains(out, "stage 4")
	})
	if code, out := cli("explain", "-c", f, "OW-AAAAAAAAAAAAAAAA"); code != 1 {
		t.Errorf("unknown reference: %d %s", code, out)
	}

	code, out := cli("client", "-c", f, "show")
	id := regexp.MustCompile(`a_[0-9a-f]{16}`).FindString(out)
	if code != 0 || id == "" {
		t.Fatalf("client show: %d %s", code, out)
	}
	start := time.Now()
	if code, out := cli("client", "-c", f, "unblock", id); code != 0 || time.Since(start) > 2*time.Second {
		t.Fatalf("unblock: %d %s after %v", code, out, time.Since(start))
	}
	if c, _ := get("/"); c != 200 {
		t.Fatalf("still blocked: %d", c)
	}
	if code, _ := cli("client", "-c", f, "unblock", "a_0000000000000000"); code != 1 {
		t.Error("unblocking a stranger should fail")
	}

	os.Remove(filepath.Join(data, "clients.json")) // so only the shutdown can bring it back
	stop()
	select {
	case c := <-exit:
		if c != 0 {
			t.Fatalf("exit %d\n%s", c, log.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not shut down")
	}
	if _, err := os.Stat(filepath.Join(data, "clients.json")); err != nil {
		t.Error("client state not saved on shutdown")
	}
	if open, _ := filepath.Glob(filepath.Join(data, "events", "*.open")); len(open) != 0 {
		t.Error("event file left open")
	}
}

func TestRefusals(t *testing.T) {
	for want, r := range map[string]learn.Refusals{
		"nothing": {},
		"12 requests from 3 visitors, no regulars":        {Requests: 12, Visitors: 3},
		"12 requests from 3 visitors, 2 of them regulars": {Requests: 12, Visitors: 3, Regulars: 2},
	} {
		if got := refusals(r); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	f := filepath.Join(t.TempDir(), "w.yaml")
	os.WriteFile(f, []byte("upstream: http://a\nmode: watch\ndata_dir: "+t.TempDir()+"\n"), 0o600)
	if _, out := cli("status", "-c", f); !strings.Contains(out, "nobody is refused") || !strings.Contains(out, "Would refuse") {
		t.Errorf("status doesn't say that it only watches: %s", out)
	}
}

func TestCaughtInWords(t *testing.T) {
	for _, c := range []struct {
		in   learn.Caught
		want string
	}{
		{learn.Caught{}, "nobody took it"},
		{learn.Caught{Visitors: 9, By: map[string]int{"/.env": 6, "link": 6, "secret": 1, "/dump.sql": 1}}, "9 visitors caught, most of them by /.env (6), the hidden link (6), /dump.sql (1)"},
	} {
		if got := caught(c.in); got != c.want {
			t.Errorf("%q", got)
		}
	}
}
