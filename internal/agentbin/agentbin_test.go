package agentbin

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/logtest"
)

// newKey makes a stand-in for the TLS CA's key.
func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// writeBin writes dir/linux/<arch>/tidepool holding data.
func writeBin(t *testing.T, dir, arch, data string) string {
	t.Helper()
	p := filepath.Join(dir, "linux", arch, "tidepool")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMessageIsDomainSeparated(t *testing.T) {
	t.Parallel()
	sum := sha256.Sum256([]byte("x"))
	m := Message("amd64", "1.2.3", sum)
	want := append([]byte("tidepool-agent-binary-v1\x00amd64\x001.2.3\x00"), sum[:]...)
	if string(m) != string(want) {
		t.Fatalf("Message = %q", m)
	}
	// A DER SEQUENCE, which starts every X.509 structure, starts 0x30.
	if m[0] == 0x30 {
		t.Fatal("the message could be taken for DER")
	}
}

func TestLoadSignsEachBinary(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	amd := writeBin(t, dir, "amd64", "amd64 binary")
	self := filepath.Join(t.TempDir(), "self")
	_ = os.WriteFile(self, []byte("own binary"), 0o600)
	k := newKey(t)
	logs := &logtest.Buffer{}
	s, err := Load(Options{Dir: dir, Self: self, SelfArch: "arm64", Version: "1.2.3", Signer: k,
		Logger: slog.New(slog.NewJSONHandler(logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if s.Version() != "1.2.3" {
		t.Errorf("Version = %q", s.Version())
	}
	for arch, want := range map[string]struct{ path, data string }{"amd64": {amd, "amd64 binary"}, "arm64": {self, "own binary"}} {
		b, ok := s.Get(arch)
		if !ok {
			t.Fatalf("no %s binary", arch)
		}
		if b.Path != want.path || b.Size != int64(len(want.data)) || b.SHA256 != sha256.Sum256([]byte(want.data)) {
			t.Errorf("%s = %+v", arch, b)
		}
		if !Verify(&k.PublicKey, arch, "1.2.3", b.SHA256, b.Signature) {
			t.Errorf("%s's signature doesn't verify", arch)
		}
		if Verify(&k.PublicKey, arch, "1.2.4", b.SHA256, b.Signature) || Verify(&newKey(t).PublicKey, arch, "1.2.3", b.SHA256, b.Signature) {
			t.Errorf("%s's signature verifies for another version or key", arch)
		}
	}
}

func TestLoadSkipsMissingBinaries(t *testing.T) {
	t.Parallel()
	logs := &logtest.Buffer{}
	s, err := Load(Options{Dir: t.TempDir(), Version: "1", Signer: newKey(t), Logger: slog.New(slog.NewJSONHandler(logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Get("amd64"); ok {
		t.Error("a missing binary is served")
	}
	if !strings.Contains(logs.String(), "none for this architecture") {
		t.Errorf("logs = %s", logs)
	}
	// The default logger.
	if _, err := Load(Options{Dir: t.TempDir(), Signer: newKey(t)}); err != nil {
		t.Fatal(err)
	}
}

// badSigner fails to sign.
type badSigner struct{ crypto.Signer }

func (badSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("no")
}

func TestLoadFails(t *testing.T) {
	t.Parallel()
	notFile := t.TempDir()
	_ = os.MkdirAll(filepath.Join(notFile, "linux", "amd64", "tidepool"), 0o755)
	unreadable := t.TempDir()
	writeBin(t, unreadable, "amd64", "x")
	_ = os.Chmod(filepath.Join(unreadable, "linux", "amd64", "tidepool"), 0)
	signs := t.TempDir()
	writeBin(t, signs, "amd64", "x")
	for name, o := range map[string]Options{
		"not a file":  {Dir: notFile, Signer: newKey(t)},
		"unreadable":  {Dir: unreadable, Signer: newKey(t)},
		"sign failed": {Dir: signs, Signer: badSigner{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if name == "unreadable" && os.Geteuid() == 0 {
				t.Skip("root reads any file")
			}
			if _, err := Load(o); err == nil {
				t.Fatal("Load succeeded")
			}
		})
	}
}

// env serves a store's routes, as the main router and the agent
// listener mount them.
type env struct {
	api   *apitest.Validator
	h     http.Handler
	key   *ecdsa.PrivateKey
	store *Store
	path  string
	logs  *logtest.Buffer
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	e := &env{api: apitest.New(t), key: newKey(t), logs: &logtest.Buffer{}}
	e.path = writeBin(t, dir, "amd64", "the agent")
	var err error
	e.store, err = Load(Options{Dir: dir, Version: "1.2.3", Signer: e.key, Logger: slog.New(slog.NewJSONHandler(e.logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Request-Id", "req")
			next.ServeHTTP(w, r)
		})
	})
	o := HandlerOptions{Store: e.store, Key: func(r *http.Request) string { return r.Header.Get("X-Test-IP") },
		Logger: slog.New(slog.NewJSONHandler(e.logs, nil))}
	Mount(o)(r)
	r.Group(func(r chi.Router) {
		r.Use(VersionHeader("1.2.3"))
		MountAgent(HandlerOptions{Store: e.store, Key: o.Key})(r)
	})
	e.h = r
	return e
}

func (e *env) get(t *testing.T, url string) apitest.Response {
	t.Helper()
	return e.api.Serve(t, e.h, httptest.NewRequestWithContext(t.Context(), http.MethodGet, url, nil))
}

func TestDownload(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, url := range []string{"/agent/download?arch=amd64", "https://localhost:8443/agent/binary?arch=amd64"} {
		r := e.get(t, url)
		if r.StatusCode != http.StatusOK || string(r.Body) != "the agent" {
			t.Fatalf("%s = %d %q", url, r.StatusCode, r.Body)
		}
		h := r.Header
		sum, _ := hex.DecodeString(h.Get(HeaderSHA256))
		sig, _ := base64.StdEncoding.DecodeString(h.Get(HeaderSignature))
		if h.Get(HeaderBinaryVersion) != "1.2.3" || h.Get("Cache-Control") != "no-store" || h.Get("Content-Length") != "9" ||
			!Verify(&e.key.PublicKey, "amd64", "1.2.3", [sha256.Size]byte(sum), sig) {
			t.Errorf("%s headers = %v", url, h)
		}
	}
	if v := e.get(t, "https://localhost:8443/agent/binary?arch=amd64").Header.Get(HeaderVersion); v != "1.2.3" {
		t.Errorf("%s = %q", HeaderVersion, v)
	}
}

// failWriter fails every write, as a client that went away.
type failWriter struct {
	*httptest.ResponseRecorder
	writes int
}

func (w *failWriter) Write([]byte) (int, error) {
	w.writes++
	return 0, errors.New("gone")
}

// TestSendStopsAtAFailedWrite stops streaming at the first write that
// fails, as at an idle deadline.
func TestSendStopsAtAFailedWrite(t *testing.T) {
	t.Parallel()
	w := &failWriter{ResponseRecorder: httptest.NewRecorder()}
	send(w, strings.NewReader(strings.Repeat("x", 3*chunk)), time.Now())
	if w.writes != 1 {
		t.Errorf("writes = %d", w.writes)
	}
	// A read error ends the body short.
	rec := httptest.NewRecorder()
	send(rec, io.MultiReader(strings.NewReader("ab"), iotest.ErrReader(errors.New("disk"))), time.Now().Add(time.Minute))
	if rec.Body.String() != "ab" {
		t.Errorf("body = %q", rec.Body)
	}
}

func TestDownloadRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for url, want := range map[string]string{
		"/agent/download?arch=386":   "invalid_arch",
		"/agent/download":            "invalid_arch",
		"/agent/download?arch=arm64": "agent_unavailable",
	} {
		r := e.get(t, url)
		if !strings.Contains(string(r.Body), want) {
			t.Errorf("%s = %d %s", url, r.StatusCode, r.Body)
		}
	}
	_ = os.Remove(e.path)
	if r := e.get(t, "/agent/download?arch=amd64"); r.StatusCode != http.StatusInternalServerError {
		t.Errorf("a binary gone since it was loaded = %d", r.StatusCode)
	}
	if !strings.Contains(e.logs.String(), "agent binaries: opening") {
		t.Errorf("logs = %s", e.logs)
	}
}

func TestDownloadLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	l := &limiter{perKey: map[string]int{}, max: PerAddress}
	for range PerAddress {
		if !l.take("a") {
			t.Fatal("refused under the limit")
		}
	}
	if l.take("a") {
		t.Fatal("an address took more than PerAddress")
	}
	l.give("a")
	if !l.take("a") {
		t.Fatal("a slot given back wasn't free")
	}
	for i := range MaxDownloads - PerAddress {
		if !l.take(string(rune('b' + i))) {
			t.Fatal("refused under the total")
		}
	}
	if l.take("other") {
		t.Fatal("more than MaxDownloads")
	}
	for range PerAddress {
		l.give("a")
	}
	if _, ok := l.perKey["a"]; ok {
		t.Error("an address with no downloads is kept")
	}

	// A download blocked mid-copy holds its slot: the address's third is
	// refused with 429.
	release := make(chan struct{})
	started := make(chan struct{}, PerAddress)
	h := handler(HandlerOptions{Store: e.store, Key: func(*http.Request) string { return "x" }, PerKey: PerAddress})
	for range PerAddress {
		go h.ServeHTTP(&blockingWriter{ResponseRecorder: httptest.NewRecorder(), started: started, release: release},
			httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/agent/download?arch=amd64", nil))
	}
	for range PerAddress {
		<-started
	}
	r := e.api.Serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "req")
		h.ServeHTTP(w, r)
	}),
		httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/agent/download?arch=amd64", nil))
	close(release)
	if r.StatusCode != http.StatusTooManyRequests || r.Header.Get("Retry-After") != "60" {
		t.Errorf("third download = %d %v", r.StatusCode, r.Header)
	}
}

// blockingWriter blocks the body's first write until release.
type blockingWriter struct {
	*httptest.ResponseRecorder
	started chan<- struct{}
	release <-chan struct{}
	once    bool
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	if !w.once {
		w.once = true
		w.started <- struct{}{}
		<-w.release
	}
	return w.ResponseRecorder.Write(p)
}
