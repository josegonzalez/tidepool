package auth

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
)

func TestHashAndVerify(t *testing.T) {
	t.Parallel()
	h := newHasher(testParams, clock.New())
	ctx := context.Background()
	hash, err := h.Hash(ctx, testPassword)
	if err != nil || !strings.HasPrefix(hash, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Fatalf("Hash = %q, %v", hash, err)
	}
	for _, tt := range []struct {
		stored, pw string
		want       bool
	}{
		{hash, testPassword, true},
		{hash, "wrong password!", false},
		{"", testPassword, false},
		{"$bcrypt$x", testPassword, false},
		{strings.Replace(hash, "v=19", "v=18", 1), testPassword, false},
		{strings.Replace(hash, "v=19", "v=x", 1), testPassword, false},
		{strings.Replace(hash, "m=64,t=1,p=1", "m=0,t=1,p=1", 1), testPassword, false},
		{strings.Replace(hash, "m=64,t=1,p=1", "garbage", 1), testPassword, false},
		{hash[:strings.LastIndex(hash, "$")] + "$!!", testPassword, false},
		{hash[:strings.LastIndex(hash, "$")] + "$", testPassword, false},
		{"$argon2id$v=19$m=64,t=1,p=1$!!$AAAA", testPassword, false},
	} {
		if got, err := h.Verify(ctx, tt.stored, tt.pw); err != nil || got != tt.want {
			t.Errorf("Verify(%q, %q) = %v, %v; want %v", tt.stored, tt.pw, got, err, tt.want)
		}
	}
}

func TestHasherBusyAndCancelled(t *testing.T) {
	t.Parallel()
	fake := clock.NewFake(start)
	h := newHasher(testParams, fake)
	h.slot <- struct{}{}
	// HashNow never waits.
	if _, err := h.HashNow(context.Background(), "x"); !errors.Is(err, ErrBusy) {
		t.Errorf("HashNow while busy = %v, want ErrBusy", err)
	}
	// Hash and Verify wait for HashWait on the clock.
	done := make(chan error, 2)
	go func() { _, err := h.Hash(context.Background(), "x"); done <- err }()
	go func() { _, err := h.Verify(context.Background(), "", "x"); done <- err }()
	if err := fake.BlockUntil(t.Context(), 2); err != nil {
		t.Fatal(err)
	}
	fake.Advance(HashWait)
	for range 2 {
		if err := <-done; !errors.Is(err, ErrBusy) {
			t.Errorf("waiting while busy = %v, want ErrBusy", err)
		}
	}
	// Past MaxHashWaiters, callers fail at once.
	h.waiting.Store(MaxHashWaiters)
	if _, err := h.Hash(context.Background(), "x"); !errors.Is(err, ErrBusy) {
		t.Errorf("Hash with a full queue = %v, want ErrBusy", err)
	}
	h.waiting.Store(0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.Hash(ctx, "x"); !errors.Is(err, context.Canceled) {
		t.Errorf("Hash with a cancelled context = %v", err)
	}
	// A slot that frees up while waiting is taken.
	go func() { _, err := h.Hash(context.Background(), "x"); done <- err }()
	if err := fake.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	h.release()
	if err := <-done; err != nil {
		t.Errorf("Hash after the slot freed = %v", err)
	}
}

func TestPasswordProblem(t *testing.T) {
	t.Parallel()
	for pw, want := range map[string]string{
		"short":                   "must be at least 12 characters",
		strings.Repeat("é", 12):   "",
		testPassword:              "",
		strings.Repeat("a", 1025): "must be at most 1024 bytes",
		generatePassword():        "",
	} {
		if got := PasswordProblem(pw); got != want {
			t.Errorf("PasswordProblem(%q) = %q, want %q", pw, got, want)
		}
	}
}

func TestLimiterPairEscalates(t *testing.T) {
	t.Parallel()
	l := newLimiter(100)
	now := start
	failN := func(n int) {
		for range n {
			if !l.fail(limitSignIn, "c", "u", false, now) {
				t.Fatal("fail refused")
			}
		}
	}
	for _, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute} {
		failN(4)
		if w := l.blocked(limitSignIn, "c", "u", false, now); w != 0 {
			t.Fatalf("blocked after 4 failures: %v", w)
		}
		failN(1)
		if w := l.blocked(limitSignIn, "c", "u", false, now); w != want {
			t.Fatalf("block = %v, want %v", w, want)
		}
		now = now.Add(want)
	}
	l.success(limitSignIn, "c", "u")
	if w := l.blocked(limitSignIn, "c", "u", false, now); w != 0 {
		t.Errorf("blocked after success: %v", w)
	}
	// Failures older than the window start a new count.
	failN(4)
	now = now.Add(limitWindow + time.Second)
	failN(1)
	if w := l.blocked(limitSignIn, "c", "u", false, now); w != 0 {
		t.Errorf("an old window counted: %v", w)
	}
}

func TestLimiterClientRule(t *testing.T) {
	t.Parallel()
	l := newLimiter(1000)
	for i := range 30 {
		l.fail(limitSignIn, "c", string(rune('a'+i%26))+string(rune('a'+i/26)), true, start)
	}
	if w := l.blocked(limitSignIn, "c", "new", true, start); w != ipBlock {
		t.Errorf("client block = %v, want %v", w, ipBlock)
	}
	if w := l.blocked(limitSignIn, "c", "new", false, start); w != 0 {
		t.Errorf("client block without the rule = %v", w)
	}
	// The current-password limiter has no client rule.
	if w := l.blocked(limitCurrent, "c", "new", true, start); w != 0 {
		t.Errorf("current-password block = %v", w)
	}
}

func TestLimiterFull(t *testing.T) {
	t.Parallel()
	l := newLimiter(2)
	for _, u := range []string{"a", "b"} {
		for range pairMaxFailures {
			l.fail(limitCurrent, "c", u, false, start)
		}
	}
	if !l.full(limitCurrent, "c", "z", false, start) {
		t.Error("full = false with every entry blocked")
	}
	if l.fail(limitCurrent, "c", "z", false, start) {
		t.Error("fail stored a key in a full table")
	}
	if l.full(limitCurrent, "c", "a", false, start) {
		t.Error("full for a key already stored")
	}
	// Once blocks expire the oldest entry is evicted.
	later := start.Add(time.Hour)
	if l.full(limitCurrent, "c", "z", false, later) {
		t.Error("full after blocks expired")
	}
	if !l.fail(limitCurrent, "c", "z", false, later) {
		t.Error("fail refused after blocks expired")
	}
	// The client table fails closed too.
	l2 := newLimiter(1)
	for range ipMaxFailures {
		l2.fail(limitSignIn, "c1", "u", true, start)
	}
	if !l2.full(limitSignIn, "c2", "u", true, start) {
		t.Error("full = false with the client table full")
	}
	if l2.fail(limitSignIn, "c2", "v", true, start) {
		t.Error("fail stored a client in a full table")
	}
	// Pruning drops old entries.
	l2.maybePrune(start.Add(time.Hour))
	if len(l2.pair.m)+len(l2.ip.m) != 0 {
		t.Errorf("prune left %d and %d entries", len(l2.pair.m), len(l2.ip.m))
	}
}

func TestLimitUsername(t *testing.T) {
	t.Parallel()
	if got := limitUsername("Vera"); got != "vera" {
		t.Errorf("limitUsername = %q", got)
	}
	if got := limitUsername("../bad"); got != invalidUsername {
		t.Errorf("limitUsername(bad) = %q", got)
	}
}

func TestSessionCookieSigning(t *testing.T) {
	t.Parallel()
	secret := []byte("0123456789abcdef0123456789abcdef")
	id := newSessionID()
	v := signSession(secret, id)
	if got, ok := verifySession(secret, v); !ok || got != id {
		t.Fatalf("verifySession = %q, %v", got, ok)
	}
	for _, bad := range []string{
		"", "nodot", v + ".x", strings.Repeat("a", 200),
		"short." + strings.SplitN(v, ".", 2)[1],
		id + ".tampered",
		signSession([]byte("another secret, also long enough!"), id),
		id + "=" + v[len(id):],
	} {
		if _, ok := verifySession(secret, bad); ok {
			t.Errorf("verifySession(%q) accepted", bad)
		}
	}
}

func TestCookieName(t *testing.T) {
	t.Parallel()
	explicit := config.AuthProxy{TrustedProxies: []string{"10.0.0.0/8"}, TrustedProxiesExplicit: true}
	for _, tt := range []struct {
		mode   string
		proxy  config.AuthProxy
		remote string
		proto  string
		tls    bool
		want   string
	}{
		{"auto", config.AuthProxy{}, "203.0.113.1:1", "", false, CookiePlain},
		{"auto", config.AuthProxy{}, "203.0.113.1:1", "", true, CookieSecure},
		{"auto", explicit, "10.0.0.1:1", "https", false, CookieSecure},
		{"auto", config.AuthProxy{TrustedProxies: config.DefaultTrustedProxies}, "10.0.0.1:1", "https", false, CookiePlain},
		{"always", config.AuthProxy{}, "203.0.113.1:1", "", false, CookieSecure},
		{"never", config.AuthProxy{}, "203.0.113.1:1", "", true, CookiePlain},
	} {
		e := newEnv(t, func(c *config.Config) {
			c.Auth.Session.SecureCookie = tt.mode
			c.Auth.Proxy = tt.proxy
		})
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = tt.remote
		if tt.proto != "" {
			r.Header.Set("X-Forwarded-Proto", tt.proto)
		}
		if tt.tls {
			r.TLS = &tls.ConnectionState{}
		}
		if got := e.svc.CookieName(r); got != tt.want {
			t.Errorf("%s %+v: CookieName = %q, want %q", tt.mode, tt, got, tt.want)
		}
	}
}

func TestSafeNext(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":               "/",
		"/vms?x=1":       "/vms?x=1",
		"//evil.example": "/",
		"https://evil":   "/",
		"/\\evil":        "/",
		"relative":       "/",
		"/a\nb":          "/",
		"/%zz":           "/",
	} {
		if got := SafeNext(in); got != want {
			t.Errorf("SafeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEarlier(t *testing.T) {
	t.Parallel()
	a, b := start, start.Add(time.Hour)
	if earlier(a, b) != a || earlier(b, a) != a {
		t.Error("earlier picked the later time")
	}
	if cutName(strings.Repeat("x", 200)) != strings.Repeat("x", 128) {
		t.Error("cutName didn't cut")
	}
}

func TestNewNeedsOptions(t *testing.T) {
	t.Parallel()
	if _, err := New(context.Background(), Options{}); err == nil {
		t.Error("New without options succeeded")
	}
}

func TestSecretKeptAcrossStarts(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	svc2, err := New(context.Background(), Options{Store: e.st, Recorder: e.rec, Config: func() *config.Config { return e.cfg }})
	if err != nil {
		t.Fatal(err)
	}
	if string(svc2.secret) != string(e.svc.secret) || len(e.svc.secret) != 32 {
		t.Error("the generated secret changed between starts")
	}
	e.cfg.Auth.Session.Secret = config.Secret(strings.Repeat("s", 32))
	if string(e.svc.sessionSecret()) != strings.Repeat("s", 32) {
		t.Error("auth.session.secret doesn't win")
	}
}

func TestPrincipal(t *testing.T) {
	t.Parallel()
	var nilP *Principal
	if nilP.IsAdmin() || nilP.MustChangePassword() {
		t.Error("nil principal is admin or must change")
	}
	p := &Principal{User: User{ID: "u", Username: "vera"}, Method: MethodToken, TokenID: "t"}
	if a := p.Actor(); a.Kind != "token" || a.TokenID != "t" || a.Name != "vera" {
		t.Errorf("token actor = %+v", a)
	}
	if (&Denial{Message: "no"}).Error() != "auth: no" {
		t.Error("Denial.Error")
	}
	if (&InputError{Field: "f", Msg: "bad"}).Error() != "f bad" {
		t.Error("InputError.Error")
	}
	if (&RateLimitedError{Wait: 61 * time.Second}).Minutes() != 2 || (&RateLimitedError{}).Seconds() != 1 {
		t.Error("RateLimitedError rounding")
	}
	if (&RateLimitedError{}).Error() == "" || !ValidRole("admin") || ValidRole("root") {
		t.Error("RateLimitedError.Error or ValidRole")
	}
}
