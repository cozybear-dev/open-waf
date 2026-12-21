package events

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	queueSize    = 8192
	flushEvery   = time.Second
	flushBytes   = 1 << 20
	segmentAge   = 10 * time.Minute
	segmentBytes = 64 << 20
	retention    = 30 * 24 * time.Hour
	stampLayout  = "20060102T150405.000"
	openSuffix   = ".open"
	retryAfter   = 10 * time.Second // when the disk refuses
)

var reSegment = regexp.MustCompile(`^events-(\d{8}T\d{6}\.\d{3})-\d+\.jsonl\.zst(\.open)?$`)

func segmentStart(name string) (time.Time, bool) {
	m := reSegment.FindStringSubmatch(name)
	if m == nil {
		return time.Time{}, false
	}
	t, err := time.Parse(stampLayout, m[1])
	return t, err == nil
}

// Writer appends events to compressed files in the background. When it can't
// keep up or can't write, it drops events and counts them; it never makes a
// request wait.
type Writer struct {
	dir     string
	max     int64 // bytes on disk, all segments together
	now     func() time.Time
	ch      chan Event
	sync    chan chan struct{}
	quit    chan struct{}
	done    chan struct{}
	once    sync.Once
	dropped atomic.Uint64

	// Owned by the goroutine.
	enc     *zstd.Encoder
	buf     []byte
	pending uint64
	f       *os.File
	start   time.Time
	size    int
	seq     int
	lastErr error
	retryAt time.Time
}

// NewWriter keeps at most max bytes of events, dropping the oldest first.
func NewWriter(dir string, now func() time.Time, max int64) (*Writer, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// Finish segments left open by a crash.
	left, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range left {
		if _, ok := segmentStart(e.Name()); ok && strings.HasSuffix(e.Name(), openSuffix) {
			p := filepath.Join(dir, e.Name())
			if err := os.Rename(p, strings.TrimSuffix(p, openSuffix)); err != nil {
				return nil, err
			}
		}
	}
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	w := &Writer{dir: dir, max: max, now: now, enc: enc, ch: make(chan Event, queueSize),
		sync: make(chan chan struct{}), quit: make(chan struct{}), done: make(chan struct{})}
	go w.run()
	return w, nil
}

func (w *Writer) Write(e Event) {
	select {
	case w.ch <- e:
	default:
		w.dropped.Add(1)
	}
}

// Dropped counts events that were lost.
func (w *Writer) Dropped() uint64 { return w.dropped.Load() }

// Sync waits until everything written so far is on disk.
func (w *Writer) Sync() {
	c := make(chan struct{})
	select {
	case w.sync <- c:
		<-c
	case <-w.done:
	}
}

func (w *Writer) Close() error {
	w.once.Do(func() { close(w.quit) })
	<-w.done
	return w.lastErr
}

func (w *Writer) run() {
	defer close(w.done)
	tick := time.NewTicker(flushEvery)
	defer tick.Stop()
	for {
		select {
		case e := <-w.ch:
			w.append(e)
		case <-tick.C:
			w.flush()
		case c := <-w.sync:
			w.drain()
			w.flush()
			close(c)
		case <-w.quit:
			w.drain()
			w.flush()
			w.closeSegment()
			return
		}
	}
}

func (w *Writer) drain() {
	for {
		select {
		case e := <-w.ch:
			w.append(e)
		default:
			return
		}
	}
}

func (w *Writer) append(e Event) {
	b, err := json.Marshal(e)
	if err != nil {
		w.dropped.Add(1)
		return
	}
	w.buf = append(append(w.buf, b...), '\n')
	w.pending++
	if len(w.buf) >= flushBytes {
		w.flush()
	}
}

// flush writes one self-contained compressed frame, so a file is readable up
// to its last flush even after a crash.
func (w *Writer) flush() {
	now := w.now()
	if w.f != nil && (now.Sub(w.start) >= segmentAge || int64(w.size) >= min(segmentBytes, w.max/4)) {
		w.closeSegment()
		w.purge(now)
	}
	if len(w.buf) == 0 {
		return
	}
	if now.Before(w.retryAt) {
		w.dropped.Add(w.pending)
		w.buf, w.pending = w.buf[:0], 0
		return
	}
	err := w.openSegment(now)
	if err == nil {
		var n int
		n, err = w.f.Write(w.enc.EncodeAll(w.buf, nil))
		w.size += n
	}
	if err != nil {
		w.dropped.Add(w.pending)
		w.closeSegment()
		w.retryAt = now.Add(retryAfter)
	}
	w.lastErr = err
	w.buf, w.pending = w.buf[:0], 0
}

func (w *Writer) openSegment(now time.Time) error {
	if w.f != nil {
		return nil
	}
	w.purge(now)
	if err := os.MkdirAll(w.dir, 0o700); err != nil {
		return err
	}
	for range 100 {
		w.seq++
		name := fmt.Sprintf("events-%s-%d.jsonl.zst%s", now.UTC().Format(stampLayout), w.seq, openSuffix)
		f, err := os.OpenFile(filepath.Join(w.dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return err
		}
		w.f, w.start, w.size = f, now, 0
		return nil
	}
	return errors.New("could not name a new event file")
}

func (w *Writer) closeSegment() {
	if w.f == nil {
		return
	}
	w.f.Close()
	if w.size == 0 {
		os.Remove(w.f.Name())
		w.f = nil
		return
	}
	os.Rename(w.f.Name(), strings.TrimSuffix(w.f.Name(), openSuffix))
	w.f = nil
}

// purge removes event files that are too old or don't fit, oldest first, and
// touches nothing else.
func (w *Writer) purge(now time.Time) {
	list, err := os.ReadDir(w.dir)
	if err != nil {
		return
	}
	type segment struct {
		path  string
		start time.Time
		size  int64
	}
	var all []segment
	var total int64
	for _, e := range list {
		t, ok := segmentStart(e.Name())
		if !ok {
			continue
		}
		s := segment{path: filepath.Join(w.dir, e.Name()), start: t}
		if fi, err := e.Info(); err == nil {
			s.size = fi.Size()
		}
		total += s.size
		all = append(all, s)
	}
	slices.SortFunc(all, func(a, b segment) int { return a.start.Compare(b.start) })
	room := w.max - min(segmentBytes, w.max/4) // for the segment about to be written
	for _, s := range all {
		if now.Sub(s.start) <= retention && total <= room {
			return
		}
		if w.f != nil && s.path == w.f.Name() {
			continue
		}
		if os.Remove(s.path) == nil {
			total -= s.size
		}
	}
}
