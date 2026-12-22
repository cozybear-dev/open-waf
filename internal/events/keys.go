// Package events records what happened, without recording what was said.
package events

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Keys are made on first run and never leave the machine.
type Keys struct{ Cookie, Hash, Traps []byte }

func LoadKeys(dir string) (Keys, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Keys{}, err
	}
	path := filepath.Join(dir, "master.key")
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		b = make([]byte, 32)
		rand.Read(b)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return Keys{}, err
		}
		_, err = f.Write(b)
		if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
			return Keys{}, err
		}
	} else if err != nil {
		return Keys{}, err
	}
	if len(b) != 32 {
		return Keys{}, fmt.Errorf("%s is damaged (%d bytes, want 32); restore it, or delete it to start with new keys", path, len(b))
	}
	sub := func(label string) []byte {
		m := hmac.New(sha256.New, b)
		m.Write([]byte(label))
		return m.Sum(nil)
	}
	return Keys{Cookie: sub("cookie"), Hash: sub("hash"), Traps: sub("traps")}, nil
}
