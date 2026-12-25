package previews

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
)

// The kinds of signed values: a ticket is carried once from the UI to a
// preview's host, and a cookie is what the host keeps. Each is signed
// with its kind, so one never passes for the other.
const (
	kindTicket = "ticket"
	kindCookie = "cookie"
)

// maxToken bounds a signed value before any work.
const maxToken = 1024

// claims is what a ticket or a cookie says.
type claims struct {
	// Preview is the one preview it is good for.
	Preview    string `json:"p"`
	User       string `json:"u"`
	Session    string `json:"s,omitempty"`
	GroupAdmin bool   `json:"g,omitempty"`
	// Absolute is when the session ends for good, and Expires when
	// this value does, in Unix seconds.
	Absolute int64 `json:"a,omitempty"`
	Expires  int64 `json:"e"`
	// Nonce makes a ticket good once.
	Nonce string `json:"n,omitempty"`
}

func mac(key []byte, kind, body string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("tidepool preview " + kind + "\x00" + body))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// sign returns "<claims>.<signature>".
func sign(key []byte, kind string, c claims) string {
	// claims holds only strings, numbers and a bool, so it encodes.
	b, _ := json.Marshal(c)
	body := base64.RawURLEncoding.EncodeToString(b)
	return body + "." + mac(key, kind, body)
}

// verify reads a value signed as kind that hasn't expired at now. With
// no key nothing verifies.
func verify(key []byte, kind, v string, now time.Time) (claims, bool) {
	body, sig, ok := strings.Cut(v, ".")
	if !ok || len(v) > maxToken || len(key) == 0 || !hmac.Equal([]byte(mac(key, kind, body)), []byte(sig)) {
		return claims{}, false
	}
	var c claims
	b, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || json.Unmarshal(b, &c) != nil || !now.Before(time.Unix(c.Expires, 0)) {
		return claims{}, false
	}
	return c, true
}

// limiter keeps a token bucket per preview (§7.18.3).
type limiter struct {
	mu sync.Mutex
	m  map[string]*bucket
}

type bucket struct {
	tokens float64
	at     time.Time
}

// allow takes a token from the preview's bucket, which holds lim.Burst
// and gains lim.RPS a second. When the bucket is empty it reports how
// long until it has one.
func (l *limiter) allow(id string, lim config.RateLimit, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]*bucket{}
	}
	rps, burst := float64(max(lim.RPS, 1)), float64(max(lim.Burst, 1))
	b := l.m[id]
	if b == nil {
		b = &bucket{tokens: burst, at: now}
		l.m[id] = b
	}
	if d := now.Sub(b.at); d > 0 {
		b.tokens = min(burst, b.tokens+d.Seconds()*rps)
		b.at = now
	}
	// A template's new limit takes the bucket down to its burst.
	b.tokens = min(b.tokens, burst)
	if b.tokens < 1 {
		return false, time.Duration((1 - b.tokens) / rps * float64(time.Second))
	}
	b.tokens--
	return true, 0
}

// forget drops the preview's bucket.
func (l *limiter) forget(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, id)
}
