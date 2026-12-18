package agentbin

import (
	"encoding/base64"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/server"
)

// Download limits: a binary is tens of megabytes. Each route has limits
// of its own.
const (
	// PerAddress is how many downloads of GET /agent/download, which
	// needs no credentials, one client address (an IPv6 address by its
	// /64) may run at once.
	PerAddress = 2
	// PerAgent is how many downloads of GET /agent/binary one agent may
	// run at once, counted by its certificate: many agents can share an
	// address behind NAT.
	PerAgent = 1
	// MaxDownloads is how many downloads each route runs at once in all.
	MaxDownloads = 64
	// writeTimeout bounds one download.
	writeTimeout = 10 * time.Minute
	// idleTimeout bounds each chunk's write, so a client that stops
	// reading or reads too slowly (under chunk bytes in idleTimeout)
	// doesn't hold its slot.
	idleTimeout = 30 * time.Second
	// chunk is how much is written under one idle deadline.
	chunk = 64 << 10
)

// HandlerOptions configures a route.
type HandlerOptions struct {
	Store *Store
	// Key names what a download counts against: a client address for
	// GET /agent/download, an agent for GET /agent/binary.
	Key func(r *http.Request) string
	// PerKey is how many downloads one key may run at once; PerAddress
	// for Mount and PerAgent for MountAgent when zero.
	PerKey int
	Logger *slog.Logger
}

// Mount returns the function that adds GET /agent/download, for the
// main router's long-lived routes (server.Options.MountStreams): it
// needs no credentials, for cloud-init installs (§7.4.3).
func Mount(o HandlerOptions) func(chi.Router) {
	if o.PerKey <= 0 {
		o.PerKey = PerAddress
	}
	h := handler(o)
	return func(r chi.Router) { r.Method(http.MethodGet, "/agent/download", h) }
}

// MountAgent returns the function that adds GET /agent/binary, for the
// agent listener's long-lived routes (server.Options.MountAgentStreams):
// the same binaries, for agents upgrading themselves with their
// certificates (§7.6.4).
func MountAgent(o HandlerOptions) func(chi.Router) {
	if o.PerKey <= 0 {
		o.PerKey = PerAgent
	}
	h := handler(o)
	return func(r chi.Router) { r.Method(http.MethodGet, "/agent/binary", h) }
}

// VersionHeader names the server's version on every answer, for the
// agent listener's middleware.
func VersionHeader(version string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(HeaderVersion, version)
			next.ServeHTTP(w, r)
		})
	}
}

// handler serves ?arch='s binary, within the download limits.
func handler(o HandlerOptions) http.Handler {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	lim := &limiter{perKey: map[string]int{}, max: o.PerKey}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arch := r.URL.Query().Get("arch")
		if !known(arch) {
			server.WriteError(w, http.StatusBadRequest, "invalid_arch", "arch must be amd64 or arm64.")
			return
		}
		b, ok := o.Store.Get(arch)
		if !ok {
			server.WriteError(w, http.StatusNotFound, "agent_unavailable", "The control server has no agent binary for this architecture.")
			return
		}
		key := o.Key(r)
		if !lim.take(key) {
			w.Header().Set("Retry-After", "60")
			server.WriteError(w, http.StatusTooManyRequests, "too_many_downloads", "Too many downloads at once; try again later.")
			return
		}
		defer lim.give(key)
		f, err := os.Open(b.Path)
		if err != nil {
			o.Logger.Error("agent binaries: opening", slog.String("path", b.Path), slog.String("error", err.Error()))
			server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
			return
		}
		defer func() { _ = f.Close() }()
		h := w.Header()
		h.Set("Content-Type", "application/octet-stream")
		h.Set("Content-Disposition", `attachment; filename="tidepool"`)
		h.Set("Content-Length", strconv.FormatInt(b.Size, 10))
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set(HeaderBinaryVersion, b.Version)
		h.Set(HeaderSHA256, hex.EncodeToString(b.SHA256[:]))
		h.Set(HeaderSignature, base64.StdEncoding.EncodeToString(b.Signature))
		w.WriteHeader(http.StatusOK)
		// A file that changed since it was signed is sent as it is, cut
		// to the size it had: the agent's check of the hash refuses it.
		send(w, io.LimitReader(f, b.Size), time.Now().Add(writeTimeout))
	})
}

// send streams src to w a chunk at a time, each chunk's write within
// idleTimeout and all of it by end.
func send(w http.ResponseWriter, src io.Reader, end time.Time) {
	rc := http.NewResponseController(w)
	buf := make([]byte, chunk)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			d := time.Now().Add(idleTimeout)
			if d.After(end) {
				d = end
			}
			_ = rc.SetWriteDeadline(d)
			if _, err := w.Write(buf[:n]); err != nil {
				return
			}
		}
		if rerr != nil {
			// EOF, or the file failed: the client sees a short body.
			return
		}
	}
}

// limiter counts downloads in all and per key.
type limiter struct {
	mu     sync.Mutex
	total  int
	max    int
	perKey map[string]int
}

func (l *limiter) take(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= MaxDownloads || l.perKey[key] >= l.max {
		return false
	}
	l.total++
	l.perKey[key]++
	return true
}

func (l *limiter) give(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.perKey[key]--; l.perKey[key] <= 0 {
		delete(l.perKey, key)
	}
}
