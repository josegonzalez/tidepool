package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
)

// HashParams are argon2id's cost parameters. They are written into each
// stored hash and read back from it, so they can be raised later.
type HashParams struct {
	// Memory is in KiB.
	Memory  uint32
	Time    uint32
	Threads uint8
}

// DefaultHashParams are Logpond's: OWASP's listed equivalent of m=19MiB
// at lower memory.
var DefaultHashParams = HashParams{Memory: 7168, Time: 5, Threads: 1}

const (
	argonSaltLen = 16
	argonKeyLen  = 32
)

// ErrBusy is returned when the hashing slot stays taken for HashWait.
var ErrBusy = errors.New("auth: password hashing is busy")

// HashWait is how long a caller waits for the hashing slot.
const HashWait = 2 * time.Second

// MaxHashWaiters is how many callers may wait for the hashing slot at
// once; more fail at once with ErrBusy.
const MaxHashWaiters = 8

// hasher bounds password hashing to one at a time, so a burst of
// sign-ins can't use up the server's memory. Callers that may wait
// (sign-in, and signed-in users) wait up to wait on the clock, at most
// MaxHashWaiters of them; public callers other than sign-in (accepting an
// invite) only take a free slot, so they can't hold sign-in back.
type hasher struct {
	params  HashParams
	slot    chan struct{}
	dummy   string
	wait    time.Duration
	clock   clock.Clock
	waiting atomic.Int32
}

func newHasher(p HashParams, clk clock.Clock) *hasher {
	h := &hasher{params: p, slot: make(chan struct{}, 1), wait: HashWait, clock: clk}
	h.dummy = hashWith(p, []byte("tidepool-dummy-password"), []byte("tidepool-dummy-s"))
	return h
}

func (h *hasher) acquire(ctx context.Context, wait bool) error {
	select {
	case h.slot <- struct{}{}:
		return nil
	default:
	}
	if !wait {
		return ErrBusy
	}
	if h.waiting.Add(1) > MaxHashWaiters {
		h.waiting.Add(-1)
		return ErrBusy
	}
	defer h.waiting.Add(-1)
	t := h.clock.NewTimer(h.wait)
	defer t.Stop()
	select {
	case h.slot <- struct{}{}:
		return nil
	case <-t.C():
		return ErrBusy
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *hasher) release() { <-h.slot }

// Hash returns the PHC string for pw, waiting for the slot.
func (h *hasher) Hash(ctx context.Context, pw string) (string, error) {
	return h.hash(ctx, pw, true)
}

// HashNow is Hash without waiting: ErrBusy when the slot is taken.
func (h *hasher) HashNow(ctx context.Context, pw string) (string, error) {
	return h.hash(ctx, pw, false)
}

func (h *hasher) hash(ctx context.Context, pw string, wait bool) (string, error) {
	if err := h.acquire(ctx, wait); err != nil {
		return "", err
	}
	defer h.release()
	salt := make([]byte, argonSaltLen)
	_, _ = rand.Read(salt) // crypto/rand.Read never fails
	return hashWith(h.params, []byte(pw), salt), nil
}

func hashWith(p HashParams, pw, salt []byte) string {
	key := argon2.IDKey(pw, salt, p.Time, p.Memory, p.Threads, argonKeyLen)
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.Memory, p.Time, p.Threads,
		b64.EncodeToString(salt), b64.EncodeToString(key))
}

// Verify checks pw against a PHC string. An empty stored hash (proxy
// users, unknown names) is checked against a fixed dummy hash, so the
// time taken doesn't reveal which names exist.
func (h *hasher) Verify(ctx context.Context, stored, pw string) (bool, error) {
	if err := h.acquire(ctx, true); err != nil {
		return false, err
	}
	defer h.release()
	real := stored != ""
	if !real {
		stored = h.dummy
	}
	return verifyPHC(stored, pw) && real, nil
}

func verifyPHC(stored, pw string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var v int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m == 0 || t == 0 || p == 0 || m > 1<<20 || t > 64 {
		return false
	}
	b64 := base64.RawStdEncoding
	salt, err := b64.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := b64.DecodeString(parts[5])
	// Every hash Tidepool writes has a key of argonKeyLen bytes.
	if err != nil || len(want) != argonKeyLen {
		return false
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, p, argonKeyLen)
	return subtle.ConstantTimeCompare(got, want) == 1
}

// PasswordProblem returns what is wrong with a new password, or "" when
// it is acceptable. The rules are Logpond's: at least 12 characters and at
// most 1,024 bytes, with no other composition rule.
func PasswordProblem(pw string) string {
	switch {
	case utf8.RuneCountInString(pw) < config.MinPasswordLength:
		return fmt.Sprintf("must be at least %d characters", config.MinPasswordLength)
	case len(pw) > config.MaxPasswordBytes:
		return fmt.Sprintf("must be at most %d bytes", config.MaxPasswordBytes)
	}
	return ""
}

// generatePassword returns a random password for a bare bootstrap_admin
// name: 20 characters of base32, which PasswordProblem accepts.
func generatePassword() string {
	return rand.Text()[:20]
}
