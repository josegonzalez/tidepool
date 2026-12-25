package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/server"
)

// CLILoginPage is the page that approves `tidepool login` (PRD §7.26.3):
// on its own it asks for a device code, and with a request's id after it
// approves a loopback request.
const CLILoginPage = "/cli"

// The limits of `tidepool login` requests.
const (
	// CLILoginLifetime is how long a request waits to be approved and its
	// token collected.
	CLILoginLifetime = 10 * time.Minute
	// CLILoginPoll is how often the CLI asks whether a request is
	// approved.
	CLILoginPoll = 2 * time.Second
	// CLILoginDefaultDays is the expiry the approval page preselects.
	CLILoginDefaultDays = 30

	maxCLILoginPending   = 1000
	maxCLILoginPerClient = 10
	// maxCLILoginPerSite is the limit of an IPv6 /56, which one customer
	// often has whole and could take many /64s from.
	maxCLILoginPerSite = 40
	// maxCLILoginApproved is how many approved requests of one user may
	// wait for their CLI. evict never drops those, so without a limit one
	// user could fill the table.
	maxCLILoginApproved = 10
	maxCLILoginClient   = 64
	cliLoginCodeLen     = 8
	cliLoginCheckLen    = 4
	// cliLoginAlphabet has no vowels, so a code spells no word, and no
	// digits, so nothing in it looks like another character (RFC 8628
	// §6.1).
	cliLoginAlphabet = "BCDFGHJKLMNPQRSTVWXZ"
)

var (
	// ErrCLILoginInvalid means there is no such request: it is unknown,
	// used, refused or expired, or the caller didn't prove it made it.
	ErrCLILoginInvalid = errors.New("auth: the CLI sign-in request is not valid")
	// ErrCLILoginPending means nobody has approved the request yet.
	ErrCLILoginPending = errors.New("auth: the CLI sign-in request is not approved yet")
	// ErrCLILoginDenied means the user denied the request.
	ErrCLILoginDenied = errors.New("auth: the CLI sign-in request was denied")
	// ErrCLILoginFull means too many requests are waiting.
	ErrCLILoginFull = errors.New("auth: too many CLI sign-in requests are waiting")
	// ErrCLILoginApprovals means the user has approved as many requests
	// as may wait for their CLI.
	ErrCLILoginApprovals = errors.New("auth: too many approved CLI sign-in requests are waiting for their CLI")
)

// cliLoginSecretRE matches a base64url SHA-256 or 32 random bytes: the
// PKCE challenge and verifier, and the state.
var cliLoginSecretRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// NewCLILogin is a request `tidepool login` makes.
type NewCLILogin struct {
	// Device asks for a code to type into the approval page; otherwise
	// the browser returns to Port on the CLI's own machine.
	Device bool
	// Client is the name of the CLI's machine, as it says itself.
	Client string
	// Scope is the widest scope the user may give the token.
	Scope string
	// Challenge is the base64url SHA-256 of the verifier that collects
	// the token.
	Challenge string
	// Port and State are the loopback listener's port, and the value
	// that tells the CLI the browser's return is for its own request.
	Port  int
	State string
}

// CLILogin is a request that waits for approval.
type CLILogin struct {
	ID     string
	Device bool
	Client string
	Scope  string
	// Port is the loopback listener's port.
	Port int
	// CheckCode is shown by the CLI and on the page of a loopback
	// request, for the user to compare.
	CheckCode string
	// ClientIP is the address the CLI asked from, and MaybeProxy says it
	// may be a proxy's (ClientAddress).
	ClientIP   string
	MaybeProxy bool
	CreatedAt  time.Time
	ExpiresAt  time.Time
}

// CallbackOrigin is the origin the browser returns to after a loopback
// request's approval, for the page's form-action.
func (c CLILogin) CallbackOrigin() string { return "http://127.0.0.1:" + strconv.Itoa(c.Port) }

// TokenName is the name the approval page proposes for the token.
func (c CLILogin) TokenName() string {
	if c.Client == "" {
		return "tidepool login"
	}
	return "tidepool login on " + c.Client
}

// CLILoginChoice is what the user approves.
type CLILoginChoice struct {
	Name  string
	Scope string
	Days  int
}

// cliLoginEntry is a request and its state.
type cliLoginEntry struct {
	CLILogin
	// client is the address the request counts against, and site the
	// wider network it is in (clientSite).
	client, site string
	challenge    string
	state        string
	// userCode is a device request's code, without its dash.
	userCode string
	denied   bool
	// by, choice and code are set by the approval; code is the one-time
	// code a loopback request's browser takes back.
	by     *Principal
	choice CLILoginChoice
	code   string
}

// cliLogins holds the requests in memory: they last CLILoginLifetime, and
// anyone can make one, so none is written to the database.
type cliLogins struct {
	mu      sync.Mutex
	m       map[string]*cliLoginEntry
	guesses *ClientLimiter
}

// prune drops the expired requests. The caller holds mu.
func (ca *cliLogins) prune(now time.Time) {
	for id, e := range ca.m {
		if !now.Before(e.ExpiresAt) {
			delete(ca.m, id)
		}
	}
}

// get returns the live request id. The caller holds mu.
func (ca *cliLogins) get(id string, now time.Time) (*cliLoginEntry, bool) {
	e, ok := ca.m[id]
	return e, ok && now.Before(e.ExpiresAt)
}

// waiting returns the request id when nobody has answered it yet. The
// caller holds mu.
func (ca *cliLogins) waiting(id string, now time.Time) (*cliLoginEntry, bool) {
	e, ok := ca.get(id, now)
	return e, ok && !e.denied && e.by == nil
}

// byCode returns the unanswered device request with the code. The caller
// holds mu.
func (ca *cliLogins) byCode(code string, now time.Time) (*cliLoginEntry, bool) {
	for id, e := range ca.m {
		if e.Device && same(e.userCode, code) {
			return ca.waiting(id, now)
		}
	}
	return nil, false
}

// codeTaken reports whether a request has the code. The caller holds mu.
func (ca *cliLogins) codeTaken(code string) bool {
	for _, e := range ca.m {
		if e.userCode == code {
			return true
		}
	}
	return false
}

// full reports whether e's client or its site has as many requests as it
// may. The caller holds mu.
func (ca *cliLogins) full(e *cliLoginEntry) bool {
	client, site := 0, 0
	for _, o := range ca.m {
		if o.client == e.client {
			client++
		}
		if o.site == e.site {
			site++
		}
	}
	return client >= maxCLILoginPerClient || (e.site != e.client && site >= maxCLILoginPerSite)
}

// evict drops the oldest request nobody approved of the site that has the
// most of them, so that whoever fills the table loses their own. It
// reports false when every request is approved: those wait only for
// their CLI. The caller holds mu.
func (ca *cliLogins) evict() bool {
	count, oldest := map[string]int{}, map[string]*cliLoginEntry{}
	for _, e := range ca.m {
		if e.by != nil {
			continue
		}
		count[e.site]++
		if o := oldest[e.site]; o == nil || e.CreatedAt.Before(o.CreatedAt) {
			oldest[e.site] = e
		}
	}
	var drop *cliLoginEntry
	for site, e := range oldest {
		if drop == nil || count[site] > count[drop.site] {
			drop = e
		}
	}
	if drop == nil {
		return false
	}
	delete(ca.m, drop.ID)
	return true
}

// clientSite is the network a client address counts in besides its own
// ClientKey: an IPv6 address's /56, and otherwise the address.
func clientSite(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if a = a.Unmap(); !a.Is6() {
		return a.String()
	}
	p, _ := a.Prefix(56)
	return p.String()
}

// approvedBy counts the live requests the user has approved whose token
// isn't collected yet. The caller holds mu.
func (ca *cliLogins) approvedBy(userID string, now time.Time) int {
	n := 0
	for _, e := range ca.m {
		if e.by != nil && e.by.User.ID == userID && now.Before(e.ExpiresAt) {
			n++
		}
	}
	return n
}

// ClientAddress returns the client address of r: the one that connected,
// or the one a trusted proxy forwarded. maybeProxy reports that r came
// with an X-Forwarded-For the server doesn't trust. Then the address may
// be a proxy's, or the client sent the header itself, so what the header
// says is never used.
func (s *Service) ClientAddress(r *http.Request) (ip string, maybeProxy bool) {
	return s.clientIP(r), r.Header.Get("X-Forwarded-For") != "" && !server.PeerTrusted(r, s.cfg().Auth.Proxy)
}

// drop drops the request id.
func (ca *cliLogins) drop(id string) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	delete(ca.m, id)
}

// dropUser drops the requests the user approved whose token isn't
// collected yet, when what the user may do has changed.
func (ca *cliLogins) dropUser(userID string) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	for id, e := range ca.m {
		if e.by != nil && e.by.User.ID == userID {
			delete(ca.m, id)
		}
	}
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// CleanText drops what text from elsewhere could use to disguise itself
// when it is shown: control characters, invisible and direction-changing
// ones, line separators and invalid UTF-8. It keeps at most limit
// characters.
func CleanText(s string, limit int) string {
	out := make([]rune, 0, min(len(s), limit))
	for _, c := range strings.TrimSpace(strings.ToValidUTF8(s, "")) {
		if len(out) == limit {
			break
		}
		if unicode.IsPrint(c) {
			out = append(out, c)
		}
	}
	return strings.TrimSpace(string(out))
}

// newCode returns n random letters of cliLoginAlphabet.
func newCode(n int) string {
	b := make([]byte, n)
	for i := range b {
		k, _ := rand.Int(rand.Reader, big.NewInt(int64(len(cliLoginAlphabet))))
		b[i] = cliLoginAlphabet[k.Int64()]
	}
	return string(b)
}

// normalUserCode is a typed code as it is stored: in upper case, without
// dashes and spaces.
func normalUserCode(s string) string {
	return strings.NewReplacer("-", "", " ", "").Replace(strings.ToUpper(strings.TrimSpace(s)))
}

func (in *NewCLILogin) check() error {
	in.Client = CleanText(in.Client, maxCLILoginClient)
	switch {
	case !ValidScope(in.Scope):
		return &InputError{Field: "scope", Msg: "must be read, vm_control or admin"}
	case in.Device && in.Scope == ScopeAdmin:
		return &InputError{Field: "scope", Msg: "can't be admin with a device code"}
	case !cliLoginSecretRE.MatchString(in.Challenge):
		return &InputError{Field: "code_challenge", Msg: "must be a base64url SHA-256"}
	case !in.Device && (in.Port < 1024 || in.Port > 65535):
		return &InputError{Field: "port", Msg: "must be from 1024 to 65535"}
	case !in.Device && !cliLoginSecretRE.MatchString(in.State):
		return &InputError{Field: "state", Msg: "must be 43 base64url characters"}
	}
	return nil
}

// StartCLILogin registers a `tidepool login` request, which anyone may
// make: it gives nothing until a signed-in user approves it. It returns
// the request and a device request's code as it is shown (`WDJB-MJHT`).
// Requests aren't audited, since anyone could fill the log; what is
// decided about them is.
func (s *Service) StartCLILogin(r *http.Request, in NewCLILogin) (CLILogin, string, error) {
	if err := in.check(); err != nil {
		return CLILogin{}, "", err
	}
	now := s.clock.Now().UTC()
	ca := &s.cliLogins
	ca.mu.Lock()
	defer ca.mu.Unlock()
	ca.prune(now)
	ip, maybeProxy := s.ClientAddress(r)
	e := &cliLoginEntry{CLILogin: CLILogin{ID: newID(), Device: in.Device, Client: in.Client, Scope: in.Scope, ClientIP: ip, MaybeProxy: maybeProxy,
		CreatedAt: now, ExpiresAt: now.Add(CLILoginLifetime)}, client: ClientKey(ip), site: clientSite(ip), challenge: in.Challenge}
	// Every client may share a proxy's address, so there the limit could
	// lock everyone out. evict holds back whoever sends the header to get
	// past the limit.
	if s.ipRule() && !maybeProxy && ca.full(e) {
		return CLILogin{}, "", ErrCLILoginFull
	}
	if len(ca.m) >= maxCLILoginPending && !ca.evict() {
		return CLILogin{}, "", ErrCLILoginFull
	}
	shown := ""
	if in.Device {
		for e.userCode == "" || ca.codeTaken(e.userCode) {
			e.userCode = newCode(cliLoginCodeLen)
		}
		shown = e.userCode[:cliLoginCodeLen/2] + "-" + e.userCode[cliLoginCodeLen/2:]
	} else {
		e.Port, e.state, e.CheckCode = in.Port, in.State, newCode(cliLoginCheckLen)
	}
	ca.m[e.ID] = e
	audit.Skip(r.Context())
	return e.CLILogin, shown, nil
}

// CLILoginRef names a request for the approval page: a loopback request
// by its ID, from the link the CLI opened, and a device request only by
// the Code its CLI shows, so that no link leads to its approval.
type CLILoginRef struct{ ID, Code string }

// cliLoginTarget and view describe a request to the audit log.
func cliLoginTarget(c CLILogin) audit.Target {
	return audit.Target{Type: "cli_login", ID: c.ID, Name: c.Client}
}

func (c CLILogin) view() map[string]any {
	v := map[string]any{"device": c.Device, "cli_address": c.ClientIP, "asked_scope": c.Scope}
	if c.MaybeProxy {
		v["cli_address_maybe_proxy"] = true
	}
	return v
}

// FindCLILogin returns the unanswered request ref names, for the
// signed-in user r is from, or ErrCLILoginInvalid. Wrong codes count
// against the user, who waits after 5 of them (a *RateLimitedError); a
// right one doesn't clear the count, or someone with a code of their own
// could guess without end.
func (s *Service) FindCLILogin(r *http.Request, ref CLILoginRef) (CLILogin, error) {
	ca, now := &s.cliLogins, s.clock.Now()
	if ref.Code == "" {
		ca.mu.Lock()
		defer ca.mu.Unlock()
		e, ok := ca.waiting(ref.ID, now)
		if !ok || e.Device {
			return CLILogin{}, ErrCLILoginInvalid
		}
		return e.CLILogin, nil
	}
	refuse := func(reason string, status int, code string) {
		s.recordFailure(r, "cli_login.guess", audit.Target{Type: "cli_login"}, map[string]any{"reason": reason}, status, code)
	}
	userID := FromContext(r.Context()).User.ID
	if wait := ca.guesses.Wait(userID, now); wait > 0 {
		refuse("rate_limited", http.StatusTooManyRequests, "rate_limited")
		return CLILogin{}, &RateLimitedError{Wait: wait}
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	e, ok := ca.byCode(normalUserCode(ref.Code), now)
	if !ok {
		ca.guesses.Fail(userID, now)
		refuse("unknown_code", http.StatusNotFound, "cli_login_invalid")
		return CLILogin{}, ErrCLILoginInvalid
	}
	return e.CLILogin, nil
}

// ApproveCLILogin approves the request ref names as the signed-in user r
// is from: whoever made it may collect a token of the user's with the
// choice's name, scope and expiry. The scope is at most the one the CLI
// asked for. It returns the URL that takes a loopback request's browser
// back to the CLI with a one-time code, and "" for a device request.
func (s *Service) ApproveCLILogin(r *http.Request, ref CLILoginRef, choice CLILoginChoice) (string, error) {
	c, err := s.FindCLILogin(r, ref)
	if err != nil {
		return s.approvedAgain(r, ref, err)
	}
	p, now := FromContext(r.Context()), s.clock.Now().UTC()
	in := choice.token(now)
	if err := in.check(p.User, now); err != nil {
		return "", err
	}
	if scopeRank(choice.Scope) > scopeRank(c.Scope) {
		return "", &InputError{Field: "scope", Msg: "can't be wider than the CLI asked for, " + c.Scope}
	}
	details := c.view()
	details["token_name"], details["scope"], details["expires_in_days"] = in.Name, in.Scope, choice.Days
	e, err := s.answerCLILogin(r, c, "cli_login.approve", details, func(e *cliLoginEntry) error {
		if s.cliLogins.approvedBy(p.User.ID, now) >= maxCLILoginApproved {
			return ErrCLILoginApprovals
		}
		e.by, e.choice, e.code = p, CLILoginChoice{Name: in.Name, Scope: in.Scope, Days: choice.Days}, newSessionID()
		return nil
	})
	if err != nil {
		return s.approvedAgain(r, ref, err)
	}
	if c.Device {
		return "", nil
	}
	return e.callback("code", e.code), nil
}

// approvedAgain is ApproveCLILogin's answer when the request isn't
// waiting, err: a double click, or a form sent again because the browser
// didn't get back to the CLI, returns to the CLI as the first one did.
func (s *Service) approvedAgain(r *http.Request, ref CLILoginRef, err error) (string, error) {
	if errors.Is(err, ErrCLILoginInvalid) {
		if back := s.CLILoginCallback(r, ref); back != "" {
			return back, nil
		}
	}
	return "", err
}

// CLILoginCallback returns the URL that takes the browser back to the
// CLI when the signed-in user r is from has approved the loopback request
// ref names and its token isn't collected yet, or "". The approval stays
// as it was given.
func (s *Service) CLILoginCallback(r *http.Request, ref CLILoginRef) string {
	ca := &s.cliLogins
	ca.mu.Lock()
	defer ca.mu.Unlock()
	e, ok := ca.get(ref.ID, s.clock.Now())
	if !ok || e.Device || e.by == nil || e.by.User.ID != FromContext(r.Context()).User.ID {
		return ""
	}
	return e.callback("code", e.code)
}

// CancelCLILogin drops the request id, whose CLI was interrupted. The
// caller proves it made the request with the verifier of its challenge;
// a wrong one is ErrCLILoginInvalid and changes nothing.
func (s *Service) CancelCLILogin(r *http.Request, id, verifier string) error {
	ca := &s.cliLogins
	ca.mu.Lock()
	defer ca.mu.Unlock()
	e, ok := ca.get(id, s.clock.Now())
	if !ok || !e.provenBy(verifier) {
		return ErrCLILoginInvalid
	}
	delete(ca.m, id)
	audit.Skip(r.Context())
	return nil
}

// DenyCLILogin refuses the request ref names. It returns the URL that
// takes a loopback request's browser back to the CLI with the refusal,
// and "" for a device request.
func (s *Service) DenyCLILogin(r *http.Request, ref CLILoginRef) (string, error) {
	c, err := s.FindCLILogin(r, ref)
	if err != nil {
		return "", err
	}
	e, err := s.answerCLILogin(r, c, "cli_login.deny", c.view(), func(e *cliLoginEntry) error {
		e.denied = true
		return nil
	})
	if err != nil || c.Device {
		return "", err
	}
	// The browser tells the CLI, which has nothing left to ask.
	s.cliLogins.drop(c.ID)
	return e.callback("error", "access_denied"), nil
}

// answerCLILogin applies the user's answer to the request c with set,
// unless the request was answered or expired since, and records it. set
// runs with the requests locked, and its error leaves the request
// waiting. An answer that can't be recorded ends the request.
func (s *Service) answerCLILogin(r *http.Request, c CLILogin, action string, details map[string]any, set func(*cliLoginEntry) error) (cliLoginEntry, error) {
	ca := &s.cliLogins
	ca.mu.Lock()
	e, ok := ca.waiting(c.ID, s.clock.Now())
	if !ok {
		ca.mu.Unlock()
		return cliLoginEntry{}, ErrCLILoginInvalid
	}
	if err := set(e); err != nil {
		ca.mu.Unlock()
		return cliLoginEntry{}, err
	}
	answered := *e
	ca.mu.Unlock()
	if err := s.rec.Record(r.Context(), audit.Entry{Action: action, Target: cliLoginTarget(c), Details: details}); err != nil {
		ca.drop(c.ID)
		return cliLoginEntry{}, err
	}
	return answered, nil
}

// callback is the CLI's loopback URL with the request's state and one
// more parameter.
func (e cliLoginEntry) callback(key, value string) string {
	return e.CallbackOrigin() + "/callback?" + url.Values{key: {value}, "state": {e.state}}.Encode()
}

// token is the choice as a token to make at now.
func (c CLILoginChoice) token(now time.Time) NewToken {
	return NewToken{Name: CleanText(c.Name, maxTokenName+1), Scope: c.Scope,
		ExpiresAt: now.Add(time.Duration(min(max(c.Days, 0), 366)) * 24 * time.Hour)}
}

// CollectCLILogin makes the token of an approved request and returns its
// value, shown only this once, the token and its user. The caller proves
// it made the request with the verifier of its challenge and, for a
// loopback request, that the browser came back to it with code. A
// request is collected once, and a wrong verifier or code ends it, so
// neither can be guessed. The token is made only now, and only while the
// sign-in that approved it is still live, so an approval nobody collects
// leaves none. It returns ErrCLILoginPending until the request is
// approved, and ErrCLILoginDenied when it was denied.
func (s *Service) CollectCLILogin(r *http.Request, id, verifier, code string) (string, Token, User, error) {
	e, err := s.takeCLILogin(id, verifier, code)
	if err != nil {
		return "", Token{}, User{}, err
	}
	// The user acts, from the CLI's address.
	ctx := audit.WithActor(r.Context(), e.by.Actor())
	details := e.view()
	details["cli_login"] = e.ID
	value, t, err := s.createToken(ctx, e.by, e.by.User.ID, e.choice.token(s.clock.Now().UTC()), details,
		func(tx *sql.Tx, owner User) error { return s.approvalLive(ctx, tx, e.by, owner) })
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrMustChangePassword):
		// The user was disabled or given a temporary password since.
		err = ErrCLILoginInvalid
	case err != nil && !errors.Is(err, ErrCLILoginInvalid):
		s.logger.Warn("auth: making a CLI sign-in's token failed", slog.String("error", err.Error()),
			slog.String("request_id", server.RequestID(ctx)))
	}
	return value, t, e.by.User, err
}

// provenBy reports whether verifier is the one of the request's
// challenge, which only the CLI that made it knows.
func (e *cliLoginEntry) provenBy(verifier string) bool {
	sum := sha256.Sum256([]byte(verifier))
	return same(base64.RawURLEncoding.EncodeToString(sum[:]), e.challenge)
}

// takeCLILogin removes and returns the approved request id, for
// CollectCLILogin.
func (s *Service) takeCLILogin(id, verifier, code string) (cliLoginEntry, error) {
	ca := &s.cliLogins
	ca.mu.Lock()
	defer ca.mu.Unlock()
	e, ok := ca.get(id, s.clock.Now())
	if !ok {
		return cliLoginEntry{}, ErrCLILoginInvalid
	}
	proven := e.provenBy(verifier)
	if proven && !e.denied && e.by == nil {
		return cliLoginEntry{}, ErrCLILoginPending
	}
	delete(ca.m, id)
	switch {
	case !proven:
		return cliLoginEntry{}, ErrCLILoginInvalid
	case e.denied:
		return cliLoginEntry{}, ErrCLILoginDenied
	case !e.Device && !same(code, e.code):
		return cliLoginEntry{}, ErrCLILoginInvalid
	}
	return *e, nil
}

// approvalLive returns ErrCLILoginInvalid when the sign-in p that
// approved a request has ended: its session is gone or expired, or the
// account's proxy link changed.
func (s *Service) approvalLive(ctx context.Context, tx *sql.Tx, p *Principal, owner User) error {
	if p.Method != MethodSession {
		if owner.ProxyName != p.User.ProxyName || !owner.ProxyLinkedAt.Equal(p.User.ProxyLinkedAt) {
			return ErrCLILoginInvalid
		}
		return nil
	}
	now := s.clock.Now()
	sess, _, err := lookupSession(ctx, tx, p.sessionHash)
	if errors.Is(err, ErrNotFound) || (err == nil && (!now.Before(sess.ExpiresAt) || !now.Before(sess.AbsoluteExpiresAt))) {
		return ErrCLILoginInvalid
	}
	return err
}
