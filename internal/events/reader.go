package events

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/klauspost/compress/zstd"
)

const maxLine = 1 << 20

var ErrNotFound = errors.New("no event with that reference")

// Read calls fn for each event in a segment until fn returns false. A segment
// cut short by a crash yields everything before the damage.
func Read(path string, fn func(*Event) bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	z, err := zstd.NewReader(f, zstd.WithDecoderConcurrency(1))
	if err != nil {
		return err
	}
	defer z.Close()
	in := bufio.NewReaderSize(z, maxLine)
	for whole := true; ; {
		line, err := in.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			whole = false // too long to be ours; skip to its end
			continue
		}
		var e Event
		if whole && json.Unmarshal(line, &e) == nil && !fn(&e) {
			return nil
		}
		if err != nil {
			return nil
		}
		whole = true
	}
}

// Finished lists the segments nothing more will be added to, oldest first.
func Finished(dir string) ([]string, error) {
	list, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var out []string
	for _, e := range list {
		if _, ok := segmentStart(e.Name()); ok && trimOpen(e.Name()) == e.Name() {
			out = append(out, e.Name())
		}
	}
	return out, err
}

// SegmentStart returns when a segment was opened.
func SegmentStart(name string) time.Time { t, _ := segmentStart(name); return t }

// Find looks up the event behind a reference.
func Find(dir, ref string) (*Event, error) {
	at, ok := refTime(ref)
	if !ok {
		return nil, fmt.Errorf("%q is not a reference; they look like %s", ref, "OW-ABCDEFGH23456789")
	}
	list, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var found *Event
	for _, e := range list {
		start, ok := segmentStart(e.Name())
		if !ok || start.After(at.Add(time.Minute)) || start.Before(at.Add(-segmentAge-time.Minute)) {
			continue
		}
		err := Read(filepath.Join(dir, e.Name()), func(ev *Event) bool {
			if ev.Ref == ref {
				found = ev
			}
			return found == nil
		})
		if errors.Is(err, os.ErrNotExist) { // finished and renamed while we looked
			err = nil
			if again, e2 := os.ReadFile(filepath.Join(dir, trimOpen(e.Name()))); e2 == nil {
				found = scanBytes(again, ref)
			}
		}
		if err != nil {
			return nil, err
		}
		if found != nil {
			return found, nil
		}
	}
	return nil, ErrNotFound
}

func trimOpen(n string) string { return string(bytes.TrimSuffix([]byte(n), []byte(openSuffix))) }

func scanBytes(b []byte, ref string) *Event {
	z, err := zstd.NewReader(nil)
	if err != nil {
		return nil
	}
	defer z.Close()
	out, _ := z.DecodeAll(b, nil)
	for line := range bytes.Lines(out) {
		var e Event
		if json.Unmarshal(line, &e) == nil && e.Ref == ref {
			return &e
		}
	}
	return nil
}
