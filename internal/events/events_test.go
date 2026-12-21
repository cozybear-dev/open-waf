package events

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

var t0 = time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

func writer(t *testing.T) (*Writer, *clock, string) {
	t.Helper()
	dir, c := filepath.Join(t.TempDir(), "events"), &clock{t: t0}
	w, err := NewWriter(dir, c.now, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	return w, c, dir
}

func files(t *testing.T, dir string) []string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(dir, "*"))
	return m
}

func TestFindInOpenAndClosedSegments(t *testing.T) {
	w, c, dir := writer(t)
	a := Event{T: c.now(), Ref: NewRef(c.now()), Action: "block", Stage: 4}
	w.Write(a)
	w.Sync()
	if e, err := Find(dir, a.Ref); err != nil || e.Stage != 4 {
		t.Fatalf("open segment: %+v %v", e, err)
	}
	c.advance(11 * time.Minute)
	b := Event{T: c.now(), Ref: NewRef(c.now()), Action: "pass"}
	w.Sync()
	w.Write(b)
	w.Sync()
	if n := len(files(t, dir)); n != 2 {
		t.Fatalf("%d segments, want 2", n)
	}
	for _, ref := range []string{a.Ref, b.Ref} {
		if _, err := Find(dir, ref); err != nil {
			t.Errorf("%s: %v", ref, err)
		}
	}
	if _, err := Find(dir, NewRef(t0)); err == nil {
		t.Error("found an event that was never written")
	}
	if _, err := Find(dir, "../../etc"); err == nil {
		t.Error("accepted a malformed reference")
	}
}

func TestCrashedSegmentIsKept(t *testing.T) {
	w, c, dir := writer(t)
	e := Event{T: c.now(), Ref: NewRef(c.now())}
	w.Write(e)
	w.Sync() // and then no Close, as after a crash
	c.advance(time.Second)
	w2, err := NewWriter(dir, c.now, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	defer w2.Close()
	if _, err := Find(dir, e.Ref); err != nil {
		t.Fatal(err)
	}
}

func TestRetention(t *testing.T) {
	w, c, dir := writer(t)
	w.Write(Event{T: c.now(), Ref: NewRef(c.now())})
	w.Sync()
	other := filepath.Join(dir, "notes.txt")
	os.WriteFile(other, []byte("keep"), 0o600)
	c.advance(31 * 24 * time.Hour)
	w.Sync()
	w.Write(Event{T: c.now(), Ref: NewRef(c.now())})
	w.Sync()
	if got := files(t, dir); len(got) != 2 {
		t.Fatalf("files = %v, want the new segment and notes.txt", got)
	}
	if _, err := os.Stat(other); err != nil {
		t.Error("removed a file it didn't create")
	}
}

func TestUnwritable(t *testing.T) {
	w, c, dir := writer(t)
	os.RemoveAll(dir)
	os.WriteFile(dir, nil, 0o600) // a file where the directory should be
	start := time.Now()
	for range 20000 {
		w.Write(Event{T: c.now(), Ref: "x"})
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("Write blocked for %v", d)
	}
	w.Sync()
	if w.Dropped() == 0 {
		t.Error("dropped events were not counted")
	}
	os.Remove(dir)
	c.advance(time.Minute) // it waits a little before trying again
	e := Event{T: c.now(), Ref: NewRef(c.now())}
	w.Write(e)
	w.Sync()
	if _, err := Find(dir, e.Ref); err != nil {
		t.Errorf("did not recover once the disk was back: %v", err)
	}
}

func TestSizeLimit(t *testing.T) {
	dir, c := filepath.Join(t.TempDir(), "events"), &clock{t: t0}
	const limit = 20_000
	w, err := NewWriter(dir, c.now, limit)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	var last string
	for range 30 {
		for range 40 {
			last = NewRef(c.now()) // random, so it doesn't compress away
			w.Write(Event{T: c.now(), Ref: last})
		}
		w.Sync()
		c.advance(11 * time.Minute)
	}
	w.Sync()
	var total int64
	for _, f := range files(t, dir) {
		st, _ := os.Stat(f)
		total += st.Size()
	}
	if total > limit || total < limit/4 {
		t.Errorf("%d bytes on disk, limit %d", total, limit)
	}
	if _, err := Find(dir, last); err != nil {
		t.Error("the newest events should be the ones kept")
	}
}

func TestReaderSkipsAnOversizedLine(t *testing.T) {
	w, c, dir := writer(t)
	big, after := Event{T: c.now(), Ref: NewRef(c.now())}, Event{T: c.now(), Ref: NewRef(c.now())}
	big.Reasons = []string{strings.Repeat("x", 5<<20)}
	w.Write(big)
	w.Write(after)
	w.Sync()
	if _, err := Find(dir, after.Ref); err != nil {
		t.Fatal(err)
	}
}

func TestKeys(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	a, err := LoadKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadKeys(dir)
	if err != nil || string(a.Hash) != string(b.Hash) || string(a.Cookie) != string(b.Cookie) {
		t.Fatal("keys changed between runs")
	}
	if len(a.Hash) != 32 || string(a.Hash) == string(a.Cookie) {
		t.Fatal("keys must be 32 bytes and different")
	}
	st, err := os.Stat(filepath.Join(dir, "master.key"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", st, err)
	}
	os.WriteFile(filepath.Join(dir, "master.key"), []byte("short"), 0o600)
	if _, err := LoadKeys(dir); err == nil {
		t.Fatal("a damaged key must be an error, not a silent new key")
	}
}
