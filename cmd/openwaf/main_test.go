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
