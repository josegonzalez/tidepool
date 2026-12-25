package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
)

var (
	testVerifier = strings.Repeat("v", 43)
	testState    = strings.Repeat("s", 43)
)

func testChallenge() string {
	sum := sha256.Sum256([]byte(testVerifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// cliRequest is a CLI's request from ip.
func cliRequest(ip string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/api/cli-login", nil)
	r.RemoteAddr = ip + ":5000"
	return r
}

// approver is a request from u's live session.
func (e *env) approver(b *browser, u User) *http.Request {
	e.t.Helper()
	r := httptest.NewRequest(http.MethodPost, CLILoginPage, nil)
	r.RemoteAddr = b.remote
	for _, c := range b.cookies {
		r.AddCookie(c)
	}
	p, err := e.svc.resolveSession(r)
	if err != nil || p == nil || p.User.ID != u.ID {
		e.t.Fatalf("resolveSession = %+v, %v", p, err)
	}
	return r.WithContext(audit.WithActor(WithPrincipal(r.Context(), p), p.Actor()))
}

func (e *env) startLoopback(scope string) CLILogin {
	e.t.Helper()
	c, code, err := e.svc.StartCLILogin(cliRequest("198.51.100.4"), NewCLILogin{Client: "laptop", Scope: scope,
		Challenge: testChallenge(), Port: 40000, State: testState})
	if err != nil || code != "" {
		e.t.Fatalf("StartCLILogin = %q, %v", code, err)
	}
	return c
}

func (e *env) startDevice(scope string) (CLILogin, string) {
	e.t.Helper()
	c, code, err := e.svc.StartCLILogin(cliRequest("198.51.100.4"), NewCLILogin{Device: true, Client: "box", Scope: scope, Challenge: testChallenge()})
	if err != nil || len(code) != 9 || code[4] != '-' {
		e.t.Fatalf("StartCLILogin = %q, %v", code, err)
	}
	return c, code
}

func (e *env) collect(id, verifier, code string) (string, Token, User, error) {
	return e.svc.CollectCLILogin(cliRequest("198.51.100.4"), id, verifier, code)
}

func choice(scope string) CLILoginChoice {
	return CLILoginChoice{Name: "my laptop", Scope: scope, Days: 30}
}

func TestCLILoginLoopback(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b, u := e.signedIn("vera", RoleDeveloper)
	c := e.startLoopback(ScopeVMControl)
	if c.CallbackOrigin() != "http://127.0.0.1:40000" || c.TokenName() != "tidepool login on laptop" || c.ClientIP != "198.51.100.4" {
		t.Errorf("request = %+v", c)
	}
	if _, _, _, err := e.collect(c.ID, testVerifier, ""); !errors.Is(err, ErrCLILoginPending) {
		t.Fatalf("before the approval = %v", err)
	}
	back, err := e.svc.ApproveCLILogin(e.approver(b, u), CLILoginRef{ID: c.ID}, choice(ScopeRead))
	if err != nil {
		t.Fatal(err)
	}
	to, err := url.Parse(back)
	if err != nil || to.Scheme != "http" || to.Host != "127.0.0.1:40000" || to.Path != "/callback" || to.Query().Get("state") != testState {
		t.Fatalf("callback = %q, %v", back, err)
	}
	if list, _ := e.svc.ListTokens(context.Background(), u.ID); len(list) != 0 {
		t.Errorf("an uncollected approval made %+v", list)
	}
	value, tok, user, err := e.collect(c.ID, testVerifier, to.Query().Get("code"))
	if err != nil {
		t.Fatal(err)
	}
	if !tokenShaped(value) || tok.Name != "my laptop" || tok.Scope != ScopeRead || user.ID != u.ID || tok.UserID != u.ID ||
		tok.CreatedVia != TokenViaSession || !tok.ExpiresAt.Equal(start.Add(30*24*time.Hour)) {
		t.Errorf("token = %q %+v for %+v", value, tok, user)
	}
	if _, _, _, err := e.collect(c.ID, testVerifier, to.Query().Get("code")); !errors.Is(err, ErrCLILoginInvalid) {
		t.Errorf("a second collection = %v", err)
	}
	if got := e.actions(); !contains(got, "cli_login.approve success user") || !contains(got, "token.create success user") {
		t.Errorf("audit = %v", got)
	}
}

func TestCLILoginProof(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b, u := e.signedIn("vera", RoleDeveloper)
	for name, try := range map[string]func(good string) (string, string){
		"wrong verifier": func(good string) (string, string) { return strings.Repeat("w", 43), good },
		"no code":        func(string) (string, string) { return testVerifier, "" },
		"wrong code":     func(string) (string, string) { return testVerifier, "x" },
	} {
		c := e.startLoopback(ScopeRead)
		back, err := e.svc.ApproveCLILogin(e.approver(b, u), CLILoginRef{ID: c.ID}, choice(ScopeRead))
		if err != nil {
			t.Fatal(err)
		}
		to, _ := url.Parse(back)
		good := to.Query().Get("code")
		verifier, code := try(good)
		if _, _, _, err := e.collect(c.ID, verifier, code); !errors.Is(err, ErrCLILoginInvalid) {
			t.Errorf("%s = %v", name, err)
		}
		// One wrong try ends the request.
		if _, _, _, err := e.collect(c.ID, testVerifier, good); !errors.Is(err, ErrCLILoginInvalid) {
			t.Errorf("%s, then right = %v", name, err)
		}
	}
	if list, _ := e.svc.ListTokens(context.Background(), u.ID); len(list) != 0 {
		t.Errorf("tokens = %+v", list)
	}
}

func TestCLILoginDevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b, u := e.signedIn("vera", RoleDeveloper)
	c, code := e.startDevice(ScopeVMControl)
	// The id, which whoever asked knows, approves nothing.
	if _, err := e.svc.FindCLILogin(e.approver(b, u), CLILoginRef{ID: c.ID}); !errors.Is(err, ErrCLILoginInvalid) {
		t.Errorf("a device request by its id = %v", err)
	}
	typed := CLILoginRef{Code: " " + strings.ToLower(strings.ReplaceAll(code, "-", " "))}
	if got, err := e.svc.FindCLILogin(e.approver(b, u), typed); err != nil || got.ID != c.ID {
		t.Fatalf("by code = %+v, %v", got, err)
	}
	if back, err := e.svc.ApproveCLILogin(e.approver(b, u), typed, choice(ScopeVMControl)); err != nil || back != "" {
		t.Fatalf("approve = %q, %v", back, err)
	}
	if value, tok, _, err := e.collect(c.ID, testVerifier, ""); err != nil || !tokenShaped(value) || tok.Scope != ScopeVMControl {
		t.Errorf("collect = %q %+v, %v", value, tok, err)
	}

	c, code = e.startDevice(ScopeRead)
	if back, err := e.svc.DenyCLILogin(e.approver(b, u), CLILoginRef{Code: code}); err != nil || back != "" {
		t.Fatalf("deny = %q, %v", back, err)
	}
	if _, _, _, err := e.collect(c.ID, testVerifier, ""); !errors.Is(err, ErrCLILoginDenied) {
		t.Errorf("a denied request = %v", err)
	}
	if _, _, _, err := e.collect(c.ID, testVerifier, ""); !errors.Is(err, ErrCLILoginInvalid) {
		t.Errorf("a denied request again = %v", err)
	}
	if got := e.actions(); !contains(got, "cli_login.deny success user") {
		t.Errorf("audit = %v", got)
	}
}

func TestCLILoginDenyLoopback(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b, u := e.signedIn("vera", RoleDeveloper)
	c := e.startLoopback(ScopeRead)
	back, err := e.svc.DenyCLILogin(e.approver(b, u), CLILoginRef{ID: c.ID})
	if err != nil || !strings.Contains(back, "error=access_denied") || !strings.Contains(back, "state="+testState) || strings.Contains(back, "code=") {
		t.Fatalf("deny = %q, %v", back, err)
	}
	if _, err := e.svc.DenyCLILogin(e.approver(b, u), CLILoginRef{ID: c.ID}); !errors.Is(err, ErrCLILoginInvalid) {
		t.Errorf("again = %v", err)
	}
}

func TestCLILoginGuesses(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b, u := e.signedIn("vera", RoleDeveloper)
	other, o := e.signedIn("omar", RoleDeveloper)
	_, code := e.startDevice(ScopeRead)
	for i := range pairMaxFailures {
		// A right code in between doesn't clear the count.
		if _, err := e.svc.FindCLILogin(e.approver(b, u), CLILoginRef{Code: code}); err != nil {
			t.Fatalf("try %d, the right code = %v", i, err)
		}
		if _, err := e.svc.FindCLILogin(e.approver(b, u), CLILoginRef{Code: "BBBB-BBBB"}); !errors.Is(err, ErrCLILoginInvalid) {
			t.Fatalf("try %d = %v", i, err)
		}
	}
	rl := &RateLimitedError{}
	if _, err := e.svc.FindCLILogin(e.approver(b, u), CLILoginRef{Code: code}); !errors.As(err, &rl) {
		t.Errorf("after the wrong codes = %v", err)
	}
	if _, err := e.svc.FindCLILogin(e.approver(other, o), CLILoginRef{Code: code}); err != nil {
		t.Errorf("another user = %v", err)
	}
	e.clock.Advance(pairFirstBlock)
	if _, err := e.svc.FindCLILogin(e.approver(b, u), CLILoginRef{Code: code}); err != nil {
		t.Errorf("after the wait = %v", err)
	}
}

func TestCLILoginExpiresAndLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b, u := e.signedIn("vera", RoleDeveloper)
	c, code := e.startDevice(ScopeRead)
	for range maxCLILoginPerClient - 1 {
		e.startDevice(ScopeRead)
	}
	in := NewCLILogin{Device: true, Scope: ScopeRead, Challenge: testChallenge()}
	if _, _, err := e.svc.StartCLILogin(cliRequest("198.51.100.4"), in); !errors.Is(err, ErrCLILoginFull) {
		t.Errorf("one more from the client = %v", err)
	}
	if got, _, err := e.svc.StartCLILogin(cliRequest("198.51.100.5"), in); err != nil || got.TokenName() != "tidepool login" {
		t.Errorf("another client = %+v, %v", got, err)
	}
	e.clock.Advance(CLILoginLifetime)
	if _, err := e.svc.FindCLILogin(e.approver(b, u), CLILoginRef{Code: code}); !errors.Is(err, ErrCLILoginInvalid) {
		t.Errorf("an expired code = %v", err)
	}
	if _, _, _, err := e.collect(c.ID, testVerifier, ""); !errors.Is(err, ErrCLILoginInvalid) {
		t.Errorf("an expired request = %v", err)
	}
	e.startDevice(ScopeRead)
	if n := len(e.svc.cliLogins.m); n != 1 {
		t.Errorf("%d requests are kept", n)
	}
}

// TestCLILoginFull checks that whoever fills the table loses their own
// requests, and nobody's approved one is dropped.
func TestCLILoginFull(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b, u := e.signedIn("vera", RoleDeveloper)
	in := NewCLILogin{Device: true, Scope: ScopeRead, Challenge: testChallenge()}
	approved, code := e.startDevice(ScopeRead)
	if _, err := e.svc.ApproveCLILogin(e.approver(b, u), CLILoginRef{Code: code}, choice(ScopeRead)); err != nil {
		t.Fatal(err)
	}
	waiting, _ := e.startDevice(ScopeRead)
	// An attacker with many /64s of a few /56s.
	n := 0
	attack := func(site int) (CLILogin, error) {
		n++
		c, _, err := e.svc.StartCLILogin(cliRequest(fmt.Sprintf("[2001:db8:%x:%x::1]", site, n%256)), in)
		return c, err
	}
	first, err := attack(1)
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Second)
	for range maxCLILoginPerSite - 1 {
		if _, err := attack(1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := attack(1); !errors.Is(err, ErrCLILoginFull) {
		t.Errorf("one more from the /56 = %v", err)
	}
	// Through a proxy the server doesn't trust, there is no limit but the
	// table's.
	proxied := func() (CLILogin, error) {
		r := cliRequest("203.0.113.1")
		r.Header.Set("X-Forwarded-For", "198.51.100.77")
		c, _, err := e.svc.StartCLILogin(r, in)
		return c, err
	}
	oldest, err := proxied()
	if err != nil || oldest.ClientIP != "203.0.113.1" || !oldest.MaybeProxy {
		t.Fatalf("through the proxy = %+v, %v", oldest, err)
	}
	e.clock.Advance(time.Second)
	for len(e.svc.cliLogins.m) < maxCLILoginPending {
		if _, err := proxied(); err != nil {
			t.Fatal(err)
		}
	}
	e.startDevice(ScopeRead)
	m := e.svc.cliLogins.m
	if len(m) != maxCLILoginPending || m[oldest.ID] != nil {
		t.Errorf("%d requests, with the oldest %v", len(m), m[oldest.ID])
	}
	for name, id := range map[string]string{"approved": approved.ID, "another address's": waiting.ID, "a smaller site's": first.ID} {
		if m[id] == nil {
			t.Errorf("dropped the %s request", name)
		}
	}
	// A table of approved requests drops none.
	for _, o := range m {
		o.by = m[approved.ID].by
	}
	if _, _, err := e.svc.StartCLILogin(cliRequest("192.0.2.1"), in); !errors.Is(err, ErrCLILoginFull) {
		t.Errorf("a table of approved ones = %v", err)
	}
}

func TestCLILoginInput(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	good := NewCLILogin{Scope: ScopeRead, Challenge: testChallenge(), Port: 40000, State: testState}
	for field, change := range map[string]func(*NewCLILogin){
		"scope":          func(in *NewCLILogin) { in.Scope = "all" },
		"code_challenge": func(in *NewCLILogin) { in.Challenge = "plain" },
		"port":           func(in *NewCLILogin) { in.Port = 80 },
		"state":          func(in *NewCLILogin) { in.State = "x" },
	} {
		in := good
		change(&in)
		ie := &InputError{}
		if _, _, err := e.svc.StartCLILogin(cliRequest("198.51.100.4"), in); !errors.As(err, &ie) || ie.Field != field {
			t.Errorf("%s = %v", field, err)
		}
	}
	ie := &InputError{}
	if _, _, err := e.svc.StartCLILogin(cliRequest("198.51.100.4"), NewCLILogin{Device: true, Scope: ScopeAdmin, Challenge: testChallenge()}); !errors.As(err, &ie) {
		t.Errorf("admin with a device code = %v", err)
	}
	if got := CleanText(" a\x1b[31m\u202eb\u200b\n\xffc  d ", 5); got != "a[31m" {
		t.Errorf("CleanText = %q", got)
	}
}

func TestCLILoginScopes(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b, u := e.signedIn("vera", RoleDeveloper)
	ab, admin := e.signedIn("ada", RoleAdmin)
	c := e.startLoopback(ScopeRead)
	ie := &InputError{}
	if _, err := e.svc.ApproveCLILogin(e.approver(b, u), CLILoginRef{ID: c.ID}, choice(ScopeVMControl)); !errors.As(err, &ie) || ie.Field != "scope" {
		t.Errorf("wider than asked = %v", err)
	}
	if _, err := e.svc.ApproveCLILogin(e.approver(ab, admin), CLILoginRef{ID: c.ID}, choice(ScopeAdmin)); !errors.As(err, &ie) {
		t.Errorf("admin nobody asked for = %v", err)
	}
	for _, days := range []int{0, 366, 1 << 40} {
		if _, err := e.svc.ApproveCLILogin(e.approver(b, u), CLILoginRef{ID: c.ID}, CLILoginChoice{Name: "x", Scope: ScopeRead, Days: days}); !errors.As(err, &ie) {
			t.Errorf("%d days = %v", days, err)
		}
	}
	c = e.startLoopback(ScopeAdmin)
	if _, err := e.svc.ApproveCLILogin(e.approver(b, u), CLILoginRef{ID: c.ID}, choice(ScopeAdmin)); !errors.Is(err, ErrAdminScope) {
		t.Errorf("a developer's admin token = %v", err)
	}
	if _, err := e.svc.ApproveCLILogin(e.approver(ab, admin), CLILoginRef{ID: c.ID}, choice(ScopeAdmin)); err != nil {
		t.Errorf("an admin's = %v", err)
	}
}

// TestCLILoginApprovalEnds checks that an approval dies with the sign-in
// that gave it.
func TestCLILoginApprovalEnds(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, end := range map[string]func(e *env, b *browser, u User, admin *Principal){
		"signed out": func(e *env, b *browser, _ User, _ *Principal) { b.do(http.MethodDelete, "/api/session", "") },
		"disabled": func(e *env, _ *browser, u User, admin *Principal) {
			if _, err := e.svc.SetDisabled(ctx, admin, u.ID, true); err != nil {
				e.t.Fatal(err)
			}
		},
		// Without the hook that drops the request, the transaction
		// refuses a disabled user.
		"disabled underneath": func(e *env, _ *browser, u User, _ *Principal) {
			if _, err := e.st.DB().Exec(`UPDATE users SET disabled_at = ? WHERE id = ?`, start, u.ID); err != nil {
				e.t.Fatal(err)
			}
		},
		"session expired": func(e *env, _ *browser, _ User, _ *Principal) {
			if _, err := e.st.DB().Exec(`UPDATE web_sessions SET expires_at = ?`, start); err != nil {
				e.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, nil)
			a := e.addUser("ada", RoleAdmin, false)
			b, u := e.signedIn("vera", RoleDeveloper)
			c, code := e.startDevice(ScopeRead)
			if _, err := e.svc.ApproveCLILogin(e.approver(b, u), CLILoginRef{Code: code}, choice(ScopeRead)); err != nil {
				t.Fatal(err)
			}
			end(e, b, u, &Principal{User: a, Role: RoleAdmin, Method: MethodSession})
			if _, _, _, err := e.collect(c.ID, testVerifier, ""); !errors.Is(err, ErrCLILoginInvalid) {
				t.Errorf("collect = %v", err)
			}
			if list, _ := e.svc.ListTokens(ctx, u.ID); len(list) != 0 {
				t.Errorf("tokens = %+v", list)
			}
		})
	}
}

func TestCLILoginThroughProxy(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *config.Config) { c.Auth.Proxy.UserHeader = "X-User" })
	u := e.addUser("vera", RoleDeveloper, false)
	approve := func() CLILogin {
		c, code := e.startDevice(ScopeRead)
		p := &Principal{User: e.user("vera"), Role: RoleDeveloper, Method: MethodProxy}
		r := httptest.NewRequest(http.MethodPost, CLILoginPage, nil)
		if _, err := e.svc.ApproveCLILogin(r.WithContext(WithPrincipal(r.Context(), p)), CLILoginRef{Code: code}, choice(ScopeRead)); err != nil {
			t.Fatal(err)
		}
		return c
	}
	if _, tok, _, err := e.collect(approve().ID, testVerifier, ""); err != nil || tok.CreatedVia != TokenViaProxy {
		t.Errorf("collect = %+v, %v", tok, err)
	}
	c := approve()
	if _, err := e.st.DB().Exec(`UPDATE users SET proxy_name = 'other', proxy_linked_at = ? WHERE id = ?`, start, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := e.collect(c.ID, testVerifier, ""); !errors.Is(err, ErrCLILoginInvalid) {
		t.Errorf("after the link changed = %v", err)
	}
}

func TestCLILoginDatabaseErrors(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b, u := e.signedIn("vera", RoleDeveloper)
	c, code := e.startDevice(ScopeRead)
	if _, err := e.svc.ApproveCLILogin(e.approver(b, u), CLILoginRef{Code: code}, choice(ScopeRead)); err != nil {
		t.Fatal(err)
	}
	_, unanswered := e.startDevice(ScopeRead)
	r := e.approver(b, u)
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := e.collect(c.ID, testVerifier, ""); err == nil || errors.Is(err, ErrCLILoginInvalid) {
		t.Errorf("collect = %v", err)
	}
	if !strings.Contains(e.logs.String(), "making a CLI sign-in's token failed") {
		t.Error("the failure isn't logged")
	}
	// An approval that can't be audited isn't given.
	if _, err := e.svc.ApproveCLILogin(r, CLILoginRef{Code: unanswered}, choice(ScopeRead)); err == nil {
		t.Error("approved without an audit entry")
	}
	if n := len(e.svc.cliLogins.m); n != 0 {
		t.Errorf("%d requests are left", n)
	}
}

func TestUserCodes(t *testing.T) {
	t.Parallel()
	for range 100 {
		if c := newCode(cliLoginCodeLen); len(c) != cliLoginCodeLen || strings.Trim(c, cliLoginAlphabet) != "" {
			t.Fatalf("code = %q", c)
		}
	}
	ca := &cliLogins{m: map[string]*cliLoginEntry{"a": {userCode: "BCDFGHJK"}}}
	if !ca.codeTaken("BCDFGHJK") || ca.codeTaken("KJHGFDCB") {
		t.Error("codeTaken")
	}
}

func TestClientAddress(t *testing.T) {
	t.Parallel()
	trust := func(proxies ...string) func(*config.Config) {
		return func(c *config.Config) {
			c.Auth.Proxy.TrustedProxiesExplicit, c.Auth.Proxy.TrustedProxies = true, proxies
		}
	}
	for name, c := range map[string]struct {
		change     func(*config.Config)
		forwarded  bool
		ip         string
		maybeProxy bool
	}{
		"direct":              {nil, false, "203.0.113.1", false},
		"an untrusted header": {nil, true, "203.0.113.1", true},
		"no proxy trusted":    {trust(), false, "203.0.113.1", false},
		"the trusted proxy":   {trust("203.0.113.1"), true, "198.51.100.77", false},
		"another proxy":       {trust("203.0.113.2"), true, "203.0.113.1", true},
	} {
		e := newEnv(t, c.change)
		r := cliRequest("203.0.113.1")
		if c.forwarded {
			r.Header.Set("X-Forwarded-For", "198.51.100.77")
		}
		if ip, maybeProxy := e.svc.ClientAddress(r); ip != c.ip || maybeProxy != c.maybeProxy {
			t.Errorf("%s = %s, %v", name, ip, maybeProxy)
		}
		got, _, err := e.svc.StartCLILogin(r, NewCLILogin{Device: true, Scope: ScopeRead, Challenge: testChallenge()})
		if err != nil {
			t.Fatal(err)
		}
		v := got.view()
		if v["cli_address"] != c.ip || (v["cli_address_maybe_proxy"] == true) != c.maybeProxy {
			t.Errorf("%s is audited as %v", name, v)
		}
	}
	for ip, want := range map[string]string{"::ffff:192.0.2.1": "192.0.2.1", "2001:db8:0:1ff::1": "2001:db8:0:100::/56", "x": "x"} {
		if got := clientSite(ip); got != want {
			t.Errorf("clientSite(%q) = %q", ip, got)
		}
	}
}

// TestCLILoginApprovals checks that one user can't fill the table with
// approved requests, which are never dropped.
func TestCLILoginApprovals(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b, u := e.signedIn("vera", RoleDeveloper)
	ob, o := e.signedIn("omar", RoleDeveloper)
	in := NewCLILogin{Device: true, Scope: ScopeRead, Challenge: testChallenge()}
	n := 0
	request := func() (CLILogin, CLILoginRef) {
		n++
		c, code, err := e.svc.StartCLILogin(cliRequest(fmt.Sprintf("192.0.2.%d", n)), in)
		if err != nil {
			t.Fatal(err)
		}
		return c, CLILoginRef{Code: code}
	}
	first, ref := request()
	for i := range maxCLILoginApproved {
		if i > 0 {
			_, ref = request()
		}
		if _, err := e.svc.ApproveCLILogin(e.approver(b, u), ref, choice(ScopeRead)); err != nil {
			t.Fatal(err)
		}
	}
	_, ref = request()
	if _, err := e.svc.ApproveCLILogin(e.approver(b, u), ref, choice(ScopeRead)); !errors.Is(err, ErrCLILoginApprovals) {
		t.Fatalf("one more = %v", err)
	}
	// Another user isn't held back, and the request still waits.
	_, other := request()
	if _, err := e.svc.ApproveCLILogin(e.approver(ob, o), other, choice(ScopeRead)); err != nil {
		t.Errorf("another user = %v", err)
	}
	if _, _, _, err := e.collect(first.ID, testVerifier, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ApproveCLILogin(e.approver(b, u), ref, choice(ScopeRead)); err != nil {
		t.Errorf("after one was collected = %v", err)
	}
	// Expired ones don't count.
	e.clock.Advance(CLILoginLifetime)
	if got := e.svc.cliLogins.approvedBy(u.ID, e.clock.Now()); got != 0 {
		t.Errorf("%d expired ones count", got)
	}
}

func TestCLILoginApprovedAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b, u := e.signedIn("vera", RoleDeveloper)
	ob, o := e.signedIn("omar", RoleDeveloper)
	c := e.startLoopback(ScopeVMControl)
	ref := CLILoginRef{ID: c.ID}
	if len(c.CheckCode) != 4 {
		t.Errorf("check code = %q", c.CheckCode)
	}
	if back := e.svc.CLILoginCallback(e.approver(b, u), ref); back != "" {
		t.Errorf("before the approval = %q", back)
	}
	first, err := e.svc.ApproveCLILogin(e.approver(b, u), ref, choice(ScopeRead))
	if err != nil {
		t.Fatal(err)
	}
	again, err := e.svc.ApproveCLILogin(e.approver(b, u), ref, CLILoginChoice{Name: "wider", Scope: ScopeVMControl, Days: 365})
	if err != nil || again != first {
		t.Errorf("again = %q, %v, want %q", again, err, first)
	}
	if _, err := e.svc.ApproveCLILogin(e.approver(ob, o), ref, choice(ScopeRead)); !errors.Is(err, ErrCLILoginInvalid) {
		t.Errorf("another user = %v", err)
	}
	to, _ := url.Parse(first)
	_, tok, _, err := e.collect(c.ID, testVerifier, to.Query().Get("code"))
	if err != nil || tok.Name != "my laptop" || tok.Scope != ScopeRead || !tok.ExpiresAt.Equal(start.Add(30*24*time.Hour)) {
		t.Errorf("token = %+v, %v", tok, err)
	}
	if _, err := e.svc.ApproveCLILogin(e.approver(b, u), ref, choice(ScopeRead)); !errors.Is(err, ErrCLILoginInvalid) {
		t.Errorf("once collected = %v", err)
	}
}

func TestCLILoginCancel(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c, _ := e.startDevice(ScopeRead)
	for range maxCLILoginPerClient - 1 {
		e.startDevice(ScopeRead)
	}
	r := cliRequest("198.51.100.4")
	if err := e.svc.CancelCLILogin(r, c.ID, strings.Repeat("w", 43)); !errors.Is(err, ErrCLILoginInvalid) {
		t.Errorf("a wrong verifier = %v", err)
	}
	if _, _, _, err := e.collect(c.ID, testVerifier, ""); !errors.Is(err, ErrCLILoginPending) {
		t.Errorf("after a wrong verifier = %v", err)
	}
	if err := e.svc.CancelCLILogin(r, c.ID, testVerifier); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.CancelCLILogin(r, c.ID, testVerifier); !errors.Is(err, ErrCLILoginInvalid) {
		t.Errorf("again = %v", err)
	}
	// Its place is free.
	e.startDevice(ScopeRead)
}
