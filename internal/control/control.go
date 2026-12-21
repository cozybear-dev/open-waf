// Package control lets the command line talk to a running proxy through files
// in its data directory, so the proxy needs no management port.
package control

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Request struct {
	Op  string `json:"op"` // sync or unblock
	Key string `json:"key,omitempty"`

	Data json.RawMessage `json:"data,omitempty"`
}

type Response struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`

	Data json.RawMessage `json:"data,omitempty"`
}

func put(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// Send asks the proxy to do something and waits for its answer.
func Send(dir string, req Request, wait time.Duration) (Response, error) {
	var res Response
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return res, err
	}
	var id [8]byte
	rand.Read(id[:])
	base := filepath.Join(dir, hex.EncodeToString(id[:]))
	if err := put(base+".req", req); err != nil {
		return res, err
	}
	defer os.Remove(base + ".res")
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if b, err := os.ReadFile(base + ".res"); err == nil {
			return res, json.Unmarshal(b, &res)
		}
	}
	os.Remove(base + ".req")
	return res, errors.New("no answer; is it running, with this data directory?")
}

// Serve answers any waiting requests.
func Serve(dir string, handle func(Request) Response) {
	list, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range list {
		name, ok := strings.CutSuffix(e.Name(), ".req")
		if !ok {
			continue
		}
		path := filepath.Join(dir, e.Name())
		b, err := os.ReadFile(path)
		if err != nil || os.Remove(path) != nil {
			continue
		}
		res := Response{Error: "unreadable request"}
		var req Request
		if json.Unmarshal(b, &req) == nil {
			res = handle(req)
		}
		put(filepath.Join(dir, name+".res"), res)
	}
}
