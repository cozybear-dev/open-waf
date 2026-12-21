package control

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "control")
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go func() {
		for ctx.Err() == nil {
			Serve(dir, func(r Request) Response {
				if r.Op == "unblock" && r.Key == "a_1" {
					return Response{OK: true}
				}
				return Response{Error: "unknown client"}
			})
			time.Sleep(5 * time.Millisecond)
		}
	}()
	if res, err := Send(dir, Request{Op: "unblock", Key: "a_1"}, 2*time.Second); err != nil || !res.OK {
		t.Fatalf("%+v %v", res, err)
	}
	if res, err := Send(dir, Request{Op: "unblock", Key: "a_2"}, 2*time.Second); err != nil || res.Error != "unknown client" {
		t.Fatalf("%+v %v", res, err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("%d files left behind", len(left))
	}
}

func TestNobodyListening(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "control")
	_, err := Send(dir, Request{Op: "sync"}, 50*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("%v", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Error("an unanswered request must not take effect later")
	}
}
