package recording

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// memFile is a File in memory that can fail.
type memFile struct {
	bytes.Buffer
	failAt   int  // fail writes once this many bytes are written; 0 never
	short    bool // write what fits before failing
	truncErr error
	syncErr  error
	closeErr error
	synced   bool
	closed   bool
}

func (f *memFile) Write(p []byte) (int, error) {
	if f.failAt > 0 && f.Len()+len(p) > f.failAt {
		n := 0
		if f.short {
			n, _ = f.Buffer.Write(p[:max(f.failAt-f.Len(), 0)])
		}
		return n, errors.New("disk full")
	}
	return f.Buffer.Write(p)
}

func (f *memFile) Sync() error { f.synced = true; return f.syncErr }
func (f *memFile) Truncate(n int64) error {
	if f.truncErr != nil {
		return f.truncErr
	}
	f.Buffer.Truncate(int(n))
	return nil
}
func (f *memFile) Close() error { f.closed = true; return f.closeErr }

func TestCastWritesAsciicast(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(start)
	f := &memFile{}
	c, err := NewCast(f, Header{Width: 80, Height: 24, Env: map[string]string{"TERM": "xterm"}}, clk)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(f.String(), `{"version":2,"width":80,"height":24,"timestamp":`) {
		t.Errorf("header not written at once: %q", f.String())
	}
	clk.Advance(1500 * time.Millisecond)
	// "é" split between two writes, and an invalid byte.
	_ = c.Event(EventOutput, []byte("caf\xc3"))
	_ = c.Event(EventOutput, []byte("\xa9 \xff"))
	_ = c.Event(EventInput, []byte("\xe2\x82"))
	_ = c.Resize(100, 40)
	_ = c.Marker("done")
	if c.Elapsed() != 1500*time.Millisecond {
		t.Errorf("Elapsed = %v", c.Elapsed())
	}
	res, err := c.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !f.synced || !f.closed || res.Size != int64(f.Len()) || len(res.SHA256) != 64 {
		t.Errorf("synced %v closed %v res %+v len %d", f.synced, f.closed, res, f.Len())
	}
	h, evs := parseCast(t, f.Bytes())
	if h.Version != 2 || h.Timestamp != start.Unix() || h.Env["TERM"] != "xterm" {
		t.Errorf("header %+v", h)
	}
	if got := stream(evs, EventOutput); got != "café \ufffd" {
		t.Errorf("output %q", got)
	}
	// An input sequence still split at the close is written as it is.
	if got := stream(evs, EventInput); got != "\ufffd\ufffd" {
		t.Errorf("input %q", got)
	}
	if stream(evs, EventResize) != "100x40" || stream(evs, EventMarker) != "done" || evs[0][0].(float64) != 1.5 {
		t.Errorf("events %v", evs)
	}
	if _, err := c.Close(); !errors.Is(err, ErrClosed) {
		t.Errorf("second Close = %v", err)
	}
	if err := c.Event(EventOutput, []byte("x")); !errors.Is(err, ErrClosed) {
		t.Errorf("Event after Close = %v", err)
	}
	if err := c.Event(EventOutput, nil); !errors.Is(err, ErrClosed) {
		t.Errorf("empty Event after Close = %v", err)
	}
}

func TestCastFlushesAfterAnInterval(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(start)
	f := &memFile{}
	c, _ := NewCast(f, Header{Width: 1, Height: 1}, clk)
	header := f.Len()
	_ = c.Event(EventOutput, []byte("hi"))
	if f.Len() != header {
		t.Fatal("an event reached the file before the interval")
	}
	clk.Advance(FlushInterval)
	if f.Len() == header {
		t.Fatal("the event didn't reach the file after the interval")
	}
	// A partial sequence alone writes nothing.
	if err := c.Event(EventOutput, []byte("\xc3")); err != nil {
		t.Fatal(err)
	}
	_, _ = c.Close()
	// A flush timer that fires after Close does nothing.
	c.flushNow()
}

func TestCastKeepsTheFirstError(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(start)
	// The header fits, the first flush doesn't.
	f := &memFile{failAt: 70}
	c, err := NewCast(f, Header{Width: 1, Height: 1}, clk)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Event(EventOutput, []byte(strings.Repeat("x", 64)))
	clk.Advance(FlushInterval)
	if err := c.Event(EventOutput, []byte("y")); err == nil || err.Error() != "disk full" {
		t.Errorf("Event = %v", err)
	}
	if err := c.Resize(1, 1); err == nil {
		t.Error("Resize after a failure succeeded")
	}
	if _, err := c.Close(); err == nil || !f.synced || !f.closed {
		t.Errorf("Close = %v, synced %v, closed %v", err, f.synced, f.closed)
	}

	// The header itself fails.
	if _, err := NewCast(&memFile{failAt: 1}, Header{}, clk); err == nil {
		t.Error("NewCast on a full disk succeeded")
	}
	// A buffer that fills fails at once.
	big := &memFile{failAt: 100}
	c, _ = NewCast(big, Header{}, clk)
	if err := c.Event(EventOutput, bytes.Repeat([]byte("z"), bufferSize+1)); err == nil {
		t.Error("an event larger than the buffer on a full disk succeeded")
	}
	if err := c.Marker("x"); err == nil {
		t.Error("a marker after a failure succeeded")
	}

	// Sync and close errors are returned.
	sf := &memFile{syncErr: errors.New("sync")}
	c, _ = NewCast(sf, Header{}, clk)
	if _, err := c.Close(); err == nil || err.Error() != "sync" {
		t.Errorf("Close = %v", err)
	}
	cf := &memFile{closeErr: errors.New("close")}
	c, _ = NewCast(cf, Header{}, clk)
	if _, err := c.Close(); err == nil || err.Error() != "close" {
		t.Errorf("Close = %v", err)
	}
	// A held sequence that can't be written at close.
	hf := &memFile{failAt: 60}
	c, _ = NewCast(hf, Header{}, clk)
	_ = c.Event(EventOutput, []byte("\xe2"))
	hf.failAt = 1
	if _, err := c.Close(); err == nil {
		t.Error("Close on a full disk succeeded")
	}
}

// A short write leaves half a line in the file; Close cuts it, so the
// recording still plays, and reports the size and SHA-256 of what is
// left.
func TestCastCutsAShortWrite(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(start)
	f := &memFile{failAt: 120, short: true}
	c, err := NewCast(f, Header{Width: 1, Height: 1}, clk)
	if err != nil {
		t.Fatal(err)
	}
	header := f.Len()
	_ = c.Event(EventOutput, []byte("first"))
	clk.Advance(FlushInterval)
	whole := f.Len()
	_ = c.Event(EventOutput, []byte(strings.Repeat("x", 200)))
	clk.Advance(FlushInterval)
	res, err := c.Close()
	if err == nil || err.Error() != "disk full" {
		t.Errorf("Close = %v", err)
	}
	if whole <= header || f.Len() != whole || res.Size != int64(whole) || !bytes.HasSuffix(f.Bytes(), []byte("\n")) {
		t.Errorf("file %d bytes (%q), result %+v, want %d", f.Len(), f.String(), res, whole)
	}
	sum := sha256.Sum256(f.Bytes())
	if res.SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("sha %s, want the file's", res.SHA256)
	}

	// A file that can't be cut reports why.
	tf := &memFile{failAt: 60, short: true, truncErr: errors.New("truncate")}
	c, _ = NewCast(tf, Header{}, clk)
	_ = c.Event(EventOutput, []byte(strings.Repeat("y", 100)))
	clk.Advance(FlushInterval)
	if _, err := c.Close(); err == nil || err.Error() != "disk full" {
		t.Errorf("Close = %v", err)
	}
}

func TestIncompleteTail(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]int{
		"":             0,
		"abc":          0,
		"\xc3":         1,
		"a\xe2\x82":    2,
		"\xf0\x9f\x98": 3,
		"\xc3\xa9":     0,
		"\xe2\x82\xac": 0,
		"\x82\x82\x82": 0,
		"\xf0\x9f":     2,
	} {
		if got := incompleteTail([]byte(in)); got != want {
			t.Errorf("incompleteTail(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestHelpers(t *testing.T) {
	t.Parallel()
	for d, want := range map[time.Duration]string{9 * time.Second: "9s", 252 * time.Second: "4m12s", 62 * time.Minute: "1h2m"} {
		if got := Short(d); got != want {
			t.Errorf("Short(%v) = %q, want %q", d, got, want)
		}
	}
	if cut("héllo", 2) != "h" || cut("abc", 5) != "abc" {
		t.Error("cut")
	}
	svc := &Service{clk: clock.NewFake(start)}
	other := clock.NewFake(start.Add(time.Hour))
	if got := svc.WithClock(other); got.clk != other || svc.clk == clock.Clock(other) {
		t.Error("WithClock")
	}
	// A service that is its own sink stays so.
	svc.sink = svc
	if got := svc.WithClock(other); got.sink != sink(got) {
		t.Error("WithClock kept the old sink")
	}
	if !(Session{Kind: KindExec, Command: "scp -t /tmp"}).UnlistedTransfer() || (Session{Kind: KindSSH}).UnlistedTransfer() {
		t.Error("UnlistedTransfer")
	}
	for in, want := range map[uint32]int{0: 7, 5: 5, 5000: 1000} {
		if got := size(in, 7); got != want {
			t.Errorf("size(%d) = %d", in, got)
		}
	}
	// Part of a second rounds up, so it is never stored as 0.
	if s := seconds(500 * time.Millisecond); !s.Valid || s.Int64 != 1 || seconds(1500*time.Millisecond).Int64 != 2 {
		t.Errorf("seconds rounding = %+v", s)
	}
	if seconds(0).Valid || seconds(90*time.Second).Int64 != 90 {
		t.Error("seconds")
	}
	if _, err := New(Options{}); err == nil {
		t.Error("New without options succeeded")
	}
}

type fakeVMs map[string]vms.VM

func (f fakeVMs) Get(_ context.Context, id string) (vms.VM, error) {
	v, ok := f[id]
	if !ok {
		return vms.VM{}, vms.ErrNotFound
	}
	return v, nil
}

// fakeVersions holds each template's policy, which every version has,
// and the local retention of its current version. As in
// templates.Service, a template that isn't found (one without a current
// version here, such as one the file no longer declares) answers
// ErrNotFound for its versions too; "broken" fails reading the template
// after its version was read.
type fakeVersions struct {
	policies map[string]string
	local    map[string]time.Duration
}

// versionLocal is the local retention every fake version has.
const versionLocal = 3 * 24 * time.Hour

func (f fakeVersions) Version(_ context.Context, id string, _ int) (templates.Version, error) {
	p, ok := f.policies[id]
	if _, current := f.local[id]; !ok || !current && id != "broken" {
		return templates.Version{}, templates.ErrNotFound
	}
	var v templates.Version
	v.Settings = config.TemplateSettings{}
	v.Settings.Recording = p
	v.Settings.RecordingRetention.Local = config.Duration(versionLocal)
	return v, nil
}

func (f fakeVersions) Get(_ context.Context, id string) (templates.Template, error) {
	if id == "broken" {
		return templates.Template{}, errors.New("broken")
	}
	l, ok := f.local[id]
	if !ok {
		return templates.Template{}, templates.ErrNotFound
	}
	var t templates.Template
	t.Settings.RecordingRetention = config.RetentionTimes{ArchiveAfter: config.Duration(time.Hour), Local: config.Duration(l),
		Archive: config.Duration(2 * l)}
	return t, nil
}

func TestServerLookup(t *testing.T) {
	t.Parallel()
	lookup := ServerLookup(fakeVMs{
		"a": {ID: "a", OwnerID: "u1", TemplateID: "t1"},
		"b": {ID: "b", OwnerID: "u2", TemplateID: "t2"},
		"c": {ID: "c", TemplateID: "gone"},
		"e": {ID: "e", TemplateID: "broken"},
		"f": {ID: "f", TemplateID: "undeclared"},
		"g": {ID: "g", OwnerID: "u1", TemplateID: "quiet"},
	}, fakeVersions{policies: map[string]string{"quiet": "off", "t1": "output_input", "t2": "something new", "broken": "output", "undeclared": "output"},
		local: map[string]time.Duration{"t1": 90 * 24 * time.Hour, "t2": versionLocal, "quiet": versionLocal}})
	ctx := context.Background()
	vm := func(id string) gateway.Target { return gateway.Target{Agent: pki.Identity{Kind: pki.KindVM, ID: id}} }
	// The retention is the current version's, not the server's.
	want := TargetInfo{OwnerID: "u1", Policy: PolicyOutputInput,
		Retention: Retention{ArchiveAfter: time.Hour, Local: 90 * 24 * time.Hour, Archive: 180 * 24 * time.Hour}}
	if ti, err := lookup(ctx, vm("a")); err != nil || ti != want {
		t.Errorf("a = %+v, %v", ti, err)
	}
	if ti, err := lookup(ctx, vm("b")); err != nil || ti.Policy != PolicyOutput || ti.Retention.Local != versionLocal {
		t.Errorf("an unknown policy = %+v, %v", ti, err)
	}
	if _, err := lookup(ctx, vm("e")); err == nil {
		t.Error("a failing template read succeeded")
	}
	// A guest's sessions on a shared server are recorded in full,
	// whatever the template says; the owner's as it says.
	if ti, err := lookup(ctx, vm("g")); err != nil || ti.Policy != PolicyOff {
		t.Errorf("the owner's on a template that records nothing = %+v, %v", ti, err)
	}
	guest := vm("g")
	guest.Guest = true
	if ti, err := lookup(ctx, guest); err != nil || ti.Policy != PolicyOutputInput {
		t.Errorf("a guest's on a template that records nothing = %+v, %v", ti, err)
	}
	// A template the file no longer declares isn't found, so the
	// session is refused.
	if _, err := lookup(ctx, vm("f")); !errors.Is(err, templates.ErrNotFound) {
		t.Errorf("an undeclared template = %v", err)
	}
	if _, err := lookup(ctx, vm("c")); err == nil {
		t.Error("a missing template version succeeded")
	}
	if _, err := lookup(ctx, vm("d")); err == nil {
		t.Error("a missing server succeeded")
	}
	if _, err := lookup(ctx, gateway.Target{Agent: pki.Identity{Kind: pki.KindHost, ID: "h"}}); err == nil {
		t.Error("a host succeeded")
	}
}

func TestAbsRefusesPathsOutside(t *testing.T) {
	t.Parallel()
	s := &Service{o: Options{DataDir: func() string { return "/data" }}}
	for _, p := range []string{"/etc/passwd", "../x", "recordings/../../x", "keys/a"} {
		if _, err := s.abs(p); err == nil {
			t.Errorf("abs(%q) succeeded", p)
		}
	}
	if got, err := s.abs("recordings/2026/a.cast"); err != nil || got != filepath.Join("/data", "recordings/2026/a.cast") {
		t.Errorf("abs = %q, %v", got, err)
	}
	if _, err := s.OpenFile(Recording{State: StateLocal, LocalPath: "../x"}); err == nil {
		t.Error("OpenFile outside succeeded")
	}
}
