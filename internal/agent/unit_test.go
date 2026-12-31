package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/logtest"
)

// fakeServer answers each path with the status and body set for it.
type fakeServer struct {
	ts *httptest.Server
	mu sync.Mutex
	// answers maps a path to its status, Retry-After and body.
	answers map[string]answer
}

type answer struct {
	status     int
	retryAfter string
	body       string
}

func newFakeServer(t *testing.T) *fakeServer {
	t.Helper()
	f := &fakeServer{answers: map[string]answer{}}
	f.ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		a, ok := f.answers[r.URL.Path]
		f.mu.Unlock()
		if !ok {
			a = answer{status: http.StatusNotFound, body: `{"error":{"code":"not_found","message":"no"}}`}
		}
		if a.retryAfter != "" {
			w.Header().Set("Retry-After", a.retryAfter)
		}
		w.WriteHeader(a.status)
		_, _ = io.WriteString(w, a.body)
	}))
	t.Cleanup(f.ts.Close)
	return f
}

func (f *fakeServer) set(path string, a answer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers[path] = a
}

func (f *fakeServer) caPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.ts.Certificate().Raw})
}

type unit struct {
	f     *fakeServer
	a     *Agent
	clock *clock.Fake
	logs  *logtest.Buffer
	dir   string
}

func newUnit(t *testing.T) *unit {
	t.Helper()
	u := &unit{f: newFakeServer(t), clock: clock.NewFake(time.Now().Truncate(time.Second)), logs: &logtest.Buffer{},
		dir: t.TempDir()}
	var err error
	u.a, err = New(Options{URL: u.f.ts.URL, CAPEM: u.f.caPEM(), StateDir: u.dir, Clock: u.clock,
		Backoff: Backoff{Min: time.Second, Max: time.Minute, Rand: func() float64 { return 0 }},
		Logger:  slog.New(slog.NewJSONHandler(u.logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// certPEM signs a certificate for k, valid from notBefore for life.
func certPEM(t *testing.T, k *ecdsa.PrivateKey, notBefore time.Time, life time.Duration) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), NotBefore: notBefore, NotAfter: notBefore.Add(life)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// identityAt is an identity whose certificate starts at notBefore and
// lasts a day.
func identityAt(t *testing.T, notBefore time.Time) Identity {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id, err := identityFrom(k, certPEM(t, k, notBefore, 24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestNewChecks(t *testing.T) {
	t.Parallel()
	ca := newFakeServer(t).caPEM()
	for _, o := range []Options{
		{URL: "http://x", CAPEM: ca, StateDir: "d"},
		{URL: "https://", CAPEM: ca, StateDir: "d"},
		{URL: "://", CAPEM: ca, StateDir: "d"},
		{URL: "https://x", CAPEM: []byte("nope"), StateDir: "d"},
		{URL: "https://x", CAPEM: ca},
	} {
		if _, err := New(o); err == nil {
			t.Errorf("New(%+v) succeeded", o)
		}
	}
	a, err := New(Options{URL: "https://x:8443/", CAPEM: ca, StateDir: "d", Backoff: Backoff{Min: time.Minute, Max: time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	if a.url != "https://x:8443" || a.backoff.Min != DefaultBackoff.Min || a.clock == nil || a.log == nil || a.dial == nil || a.streams == nil {
		t.Errorf("defaults = %+v", a)
	}
	if tok, err := a.token(); tok != "" || err != nil {
		t.Errorf("default token = %q, %v", tok, err)
	}
}

func TestBackoff(t *testing.T) {
	t.Parallel()
	b := Backoff{Min: time.Second, Max: 5 * time.Second, Rand: func() float64 { return 0.5 }}
	var got []time.Duration
	for range 5 {
		got = append(got, b.Next())
	}
	want := []time.Duration{750 * time.Millisecond, 1500 * time.Millisecond, 3 * time.Second, 3750 * time.Millisecond, 3750 * time.Millisecond}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("Next %d = %v, want %v", i, got[i], want[i])
		}
	}
	b.Reset()
	if d := b.Next(); d != 750*time.Millisecond {
		t.Errorf("after Reset = %v", d)
	}
	// The default source stays within [d/2, d).
	r := Backoff{Min: time.Second, Max: time.Second}
	if d := r.Next(); d < 500*time.Millisecond || d >= time.Second {
		t.Errorf("jittered = %v", d)
	}
}

func TestRenewIfDue(t *testing.T) {
	t.Parallel()
	refused := map[string]answer{
		"refused":    {status: 401, body: `{"error":{"code":"invalid_certificate","message":"m"}}`},
		"not newest": {status: 409, body: `{"error":{"code":"not_newest","message":"m"}}`},
	}
	for name, ans := range refused {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u := newUnit(t)
			id := identityAt(t, u.clock.Now().Add(-13*time.Hour))
			if err := saveIdentity(u.dir, id); err != nil {
				t.Fatal(err)
			}
			u.f.set("/agent/renew", ans)
			if _, err := u.a.renewIfDue(t.Context(), id); err == nil {
				t.Error("renewIfDue succeeded")
			}
			if _, err := loadIdentity(u.dir); !errors.Is(err, errNoIdentity) {
				t.Errorf("the refused identity is kept: %v", err)
			}
		})
	}
	t.Run("retry later", func(t *testing.T) {
		t.Parallel()
		u := newUnit(t)
		id := identityAt(t, u.clock.Now().Add(-13*time.Hour))
		// Not due yet: nothing is asked.
		young := identityAt(t, u.clock.Now())
		if got, err := u.a.renewIfDue(t.Context(), young); err != nil || got.Leaf != young.Leaf {
			t.Errorf("renewIfDue(young) = %v", err)
		}
		u.f.set("/agent/renew", answer{status: 429, retryAfter: "90", body: `{"error":{"code":"renew_too_soon","message":"m"}}`})
		got, err := u.a.renewIfDue(t.Context(), id)
		if err != nil || got.Leaf != id.Leaf {
			t.Fatalf("renewIfDue = %v", err)
		}
		if want := u.clock.Now().Add(90 * time.Second); !u.a.renewAt(id).Equal(want) {
			t.Errorf("renewAt = %v, want %v", u.a.renewAt(id), want)
		}
		// Before then, no request.
		u.f.set("/agent/renew", answer{status: 500, body: "x"})
		if _, err := u.a.renewIfDue(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		u.clock.Advance(2 * time.Minute)
		if _, err := u.a.renewIfDue(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(u.logs.String(), "500") {
			t.Errorf("logs:\n%s", u.logs.String())
		}
		// A success that can't be saved is a failure too.
		u.clock.Advance(2 * time.Minute)
		u.f.set("/agent/renew", answer{status: 200, body: `{"certificate":"nope"}`})
		if _, err := u.a.renewIfDue(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("forget fails", func(t *testing.T) {
		t.Parallel()
		u := newUnit(t)
		id := identityAt(t, u.clock.Now().Add(-13*time.Hour))
		file := filepath.Join(t.TempDir(), "file")
		_ = os.WriteFile(file, nil, 0o600)
		u.a.dir = file
		u.f.set("/agent/renew", refused["refused"])
		if _, err := u.a.renewIfDue(t.Context(), id); err == nil || !strings.Contains(err.Error(), "dropping") {
			t.Errorf("renewIfDue = %v", err)
		}
		u.f.set("/agent/tunnel", refused["refused"])
		if err := u.a.session(t.Context(), id); err == nil || !strings.Contains(err.Error(), "dropping") {
			t.Errorf("session = %v", err)
		}
		if _, err := u.a.identity(t.Context()); err == nil {
			t.Error("identity in a file succeeded")
		}
	})
}

func TestIdentityPaths(t *testing.T) {
	t.Parallel()
	u := newUnit(t)
	// A key that can't be read is dropped and the agent joins; the
	// token can't be read.
	_ = os.WriteFile(filepath.Join(u.dir, identityFile), []byte("junk"), 0o600)
	u.a.token = func() (string, error) { return "", errors.New("unreadable") }
	if _, err := u.a.identity(t.Context()); err == nil || !strings.Contains(err.Error(), "unreadable") {
		t.Errorf("identity = %v", err)
	}
	if !strings.Contains(u.logs.String(), "can't be read") {
		t.Errorf("logs:\n%s", u.logs.String())
	}
	// The join is refused.
	u.a.token = func() (string, error) { return "tpj_x", nil }
	u.f.set("/agent/join", answer{status: 401, body: `{"error":{"code":"invalid_token","message":"m"}}`})
	_, err := u.a.identity(t.Context())
	var ae *APIError
	if !errors.As(err, &ae) || ae.Code != "invalid_token" || !strings.Contains(err.Error(), "401 invalid_token") {
		t.Errorf("identity = %v", err)
	}
	// The join's certificate can't be saved.
	file := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(file, nil, 0o600)
	u2 := newUnit(t)
	u2.a.token = u.a.token
	u2.a.dir = filepath.Join(file, "sub")
	u2.f.set("/agent/join", answer{status: 200, body: `{"certificate":"nope"}`})
	if _, err := u2.a.identity(t.Context()); err == nil {
		t.Error("a join with a bad certificate succeeded")
	}
}

func TestSaveUnderAFile(t *testing.T) {
	t.Parallel()
	u := newUnit(t)
	file := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(file, nil, 0o600)
	id := identityAt(t, u.clock.Now())
	if err := saveIdentity(filepath.Join(file, "sub"), id); err == nil {
		t.Error("saveIdentity under a file succeeded")
	}
}

func TestPostErrors(t *testing.T) {
	t.Parallel()
	u := newUnit(t)
	u.f.set("/x", answer{status: 200, body: "not json"})
	var out struct{}
	if err := u.a.post(t.Context(), "/x", nil, struct{}{}, &out); err == nil {
		t.Error("post with a bad answer succeeded")
	}
	u.f.set("/y", answer{status: 500, body: "not json"})
	err := u.a.post(t.Context(), "/y", nil, struct{}{}, &out)
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 500 || ae.Code != "" {
		t.Errorf("post = %v", err)
	}
	u.a.url = "https://127.0.0.1:1"
	if err := u.a.post(t.Context(), "/x", nil, struct{}{}, &out); err == nil {
		t.Error("post to a closed port succeeded")
	}
	u.a.url = "https://bad host"
	if err := u.a.post(t.Context(), "/x", nil, struct{}{}, &out); err == nil {
		t.Error("post to a bad URL succeeded")
	}
}

func TestIdentityFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	if _, err := identityFrom(k, []byte("nope")); err == nil {
		t.Error("identityFrom(no PEM) succeeded")
	}
	if _, err := identityFrom(k, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")})); err == nil {
		t.Error("identityFrom(bad DER) succeeded")
	}
	if _, err := identityFrom(k, certPEM(t, other, now, time.Hour)); err == nil {
		t.Error("identityFrom(another key) succeeded")
	}
	id, err := identityFrom(k, certPEM(t, k, now, time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !id.RenewAfter.Equal(now.Add(30*time.Minute).Truncate(time.Second)) && id.RenewAfter.Sub(now) > 31*time.Minute {
		t.Errorf("RenewAfter = %v", id.RenewAfter)
	}
	if err := saveIdentity(dir, id); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, identityFile)
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Errorf("identity file mode = %v", info.Mode())
	}
	got, err := loadIdentity(dir)
	if err != nil || !got.Leaf.Equal(id.Leaf) {
		t.Fatalf("loadIdentity = %v", err)
	}
	// A key without a certificate isn't an identity.
	data, _ := os.ReadFile(path)
	key, _ := pem.Decode(data)
	_ = os.WriteFile(path, pem.EncodeToMemory(key), 0o600)
	if _, err := loadIdentity(dir); err == nil || errors.Is(err, errNoIdentity) {
		t.Errorf("loadIdentity(no cert) = %v", err)
	}
	for name, data := range map[string][]byte{
		"no key":  []byte("junk"),
		"bad key": pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("x")}),
	} {
		_ = os.WriteFile(path, data, 0o600)
		if _, err := loadIdentity(dir); err == nil || errors.Is(err, errNoIdentity) {
			t.Errorf("loadIdentity(%s) = %v", name, err)
		}
	}
	// An identity file that is a directory can't be read, replaced or
	// dropped.
	d2 := t.TempDir()
	_ = os.Mkdir(filepath.Join(d2, identityFile), 0o700)
	_ = os.WriteFile(filepath.Join(d2, identityFile, "x"), nil, 0o600)
	if _, err := loadIdentity(d2); err == nil || errors.Is(err, errNoIdentity) {
		t.Errorf("loadIdentity(a directory) = %v", err)
	}
	if err := saveIdentity(d2, id); err == nil {
		t.Error("saveIdentity over a directory succeeded")
	}
	if err := dropIdentity(d2); err == nil {
		t.Error("dropIdentity of a full directory succeeded")
	}
	// A state directory under a file can't be made.
	d4 := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(d4, nil, 0o600)
	if err := saveIdentity(filepath.Join(d4, "state"), id); err == nil {
		t.Error("saveIdentity under a file succeeded")
	}
	// A directory that can't be written, except by root, who writes
	// anywhere.
	d5 := t.TempDir()
	_ = os.Chmod(d5, 0o500)
	t.Cleanup(func() { _ = os.Chmod(d5, 0o700) })
	if err := saveIdentity(d5, id); err == nil && os.Geteuid() != 0 {
		t.Error("saveIdentity in a read-only directory succeeded")
	}
	if err := syncDir(filepath.Join(d5, "gone")); err == nil {
		t.Error("syncDir of a missing directory succeeded")
	}
}

// TestUnsavedIdentityKept fails to save an identity: the agent keeps it
// in memory, since the server issued it, and saves it later.
func TestUnsavedIdentityKept(t *testing.T) {
	t.Parallel()
	u := newUnit(t)
	file := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(file, nil, 0o600)
	u.a.dir = filepath.Join(file, "sub")
	id := identityAt(t, u.clock.Now())
	u.a.keep(id)
	if !u.a.unsaved || u.a.cur == nil {
		t.Fatal("an identity that wasn't saved was dropped")
	}
	got, err := u.a.identity(t.Context())
	if err != nil || got.Leaf != id.Leaf {
		t.Fatalf("identity = %v", err)
	}
	if n := strings.Count(u.logs.String(), "keeping it in memory"); n != 2 {
		t.Errorf("save failures logged %d times", n)
	}
	u.a.dir = u.dir
	if _, err := u.a.identity(t.Context()); err != nil || u.a.unsaved {
		t.Fatalf("identity = %v, unsaved %v", err, u.a.unsaved)
	}
	if got, err := loadIdentity(u.dir); err != nil || !got.Leaf.Equal(id.Leaf) {
		t.Errorf("loadIdentity = %v", err)
	}
}

// TestStateDirMadePrivate opens the state directory to other users:
// New makes it private again, and refuses a file in its place.
func TestStateDirMadePrivate(t *testing.T) {
	t.Parallel()
	ca := newFakeServer(t).caPEM()
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o755)
	if _, err := New(Options{URL: "https://x", CAPEM: ca, StateDir: dir}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("state directory mode = %v", fi.Mode().Perm())
	}
	// Command output files and home credentials an earlier agent left
	// are removed; the rest stays.
	_ = os.WriteFile(filepath.Join(dir, "command-123.out"), []byte("x"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "command-123.err"), []byte("x"), 0o600)
	_ = os.MkdirAll(filepath.Join(dir, credentialsName), 0o700)
	_ = os.WriteFile(filepath.Join(dir, credentialsName, "keytab"), []byte("x"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "keep"), []byte("x"), 0o600)
	if _, err := New(Options{URL: "https://x", CAPEM: ca, StateDir: dir}); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 || left[0].Name() != "keep" {
		t.Errorf("state directory holds %v", left)
	}
	file := filepath.Join(dir, "file")
	_ = os.WriteFile(file, nil, 0o600)
	if _, err := New(Options{URL: "https://x", CAPEM: ca, StateDir: file}); err == nil {
		t.Error("New with a file as the state directory succeeded")
	}
	if _, err := New(Options{URL: "https://x", CAPEM: ca, StateDir: filepath.Join(file, "sub")}); err == nil {
		t.Error("New with a state directory under a file succeeded")
	}
	// A link isn't followed: its target keeps its mode.
	target := t.TempDir()
	_ = os.Chmod(target, 0o755)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Options{URL: "https://x", CAPEM: ca, StateDir: link}); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("New with a link = %v", err)
	}
	if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o755 {
		t.Errorf("the link's target mode = %v", fi.Mode().Perm())
	}
}

// TestUnreadableIdentityKept can't read the identity file for a reason
// other than its contents: it is kept, and the error returned for a
// retry.
func TestUnreadableIdentityKept(t *testing.T) {
	t.Parallel()
	u := newUnit(t)
	path := filepath.Join(u.dir, identityFile)
	_ = os.Mkdir(path, 0o700)
	if _, err := u.a.identity(t.Context()); err == nil || errors.Is(err, errBadIdentity) {
		t.Errorf("identity = %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("the identity was dropped: %v", err)
	}
}

func TestSessionDialFails(t *testing.T) {
	t.Parallel()
	u := newUnit(t)
	id := identityAt(t, u.clock.Now())
	u.a.url = "https://127.0.0.1:1"
	if err := u.a.session(context.Background(), id); err == nil {
		t.Error("session to a closed port succeeded")
	}
}
