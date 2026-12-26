// Package enroll issues join tokens and exchanges them for agents'
// mTLS certificates (PRD §7.4.4, §7.35.1, §8.7.1).
//
// A join token is valid once, for TokenTTL. A vm token is bound to the
// server it was made for; a host token carries the host profile and the
// initial labels the host enrolls with, or names the enrolled host it
// enrolls again. Only the token's SHA-256 is stored.
//
// Join exchanges a vm token and a certificate request for a certificate
// from the TLS CA naming the server, valid for pki.AgentCertLifetime.
// Enroll does the same for a host token, adding the host through
// Options.Hosts in the same transaction.
// The agent renews at half that with Renew, which only the agent's
// newest certificate may do and which revokes the certificate it
// replaces; enrollapi limits how often an agent renews. Every
// certificate is a row of agent_certs, and Authenticate checks it on
// every request of the agent listener, so revoking one
// (RevokeAgent, when a server is terminated or a host deregistered)
// takes effect at once; there is no CRL, since the control server is
// the only party that checks the certificates.
//
// Creating, using and revoking tokens and issuing, renewing and revoking
// certificates are audited, failures included.
package enroll

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/store"
)

const (
	// TokenTTL is how long a join token is valid (§7.4.4).
	TokenTTL = 15 * time.Minute
	// TokenPrefix starts every join token.
	TokenPrefix = "tpj_"
	// MaxHostTokensPerUser bounds the host join tokens a user has made
	// that can still be used.
	MaxHostTokensPerUser = 100
	// MaxNameRefusals is how many times a host join token is refused
	// because another host has the name before it is revoked, so a token
	// can't be used to try out hosts' names. The count is kept in memory,
	// as a token lives for TokenTTL.
	MaxNameRefusals = 10
	// tokenHexLen is the length of a token's random part in hex.
	tokenHexLen = 64
	// MinRenewInterval is the least time between two certificates of an
	// agent: a renewal sooner than this after the last one is refused.
	MinRenewInterval = time.Minute
	// Retention is how long expired tokens and certificates are kept,
	// for the record, before Purge deletes them.
	Retention = 30 * 24 * time.Hour
	// RenewedRetention is how long a certificate a renewal replaced is
	// kept once it expired: nothing checks it any more, and the audit
	// log keeps its renewal, so it goes sooner than other certificates.
	RenewedRetention = 24 * time.Hour
	// purgeableCerts selects the certificates Purge deletes, given the
	// Retention cutoff, ReasonRenewed and the RenewedRetention cutoff.
	purgeableCerts = `not_after < ? OR (revoke_reason = ? AND not_after < ?)`
	// purgeInterval is how often Run purges.
	purgeInterval = time.Hour
)

// Revocation reasons.
const (
	ReasonRenewed      = "renewed"
	ReasonRejoined     = "rejoined"
	ReasonTerminated   = "terminated"
	ReasonDeregistered = "deregistered"
	// ReasonReplaced is a server's certificate from an instance a
	// create retry replaced with a new one.
	ReasonReplaced = "replaced"
)

// Errors, each a refusal the API answers with its own code.
var (
	// ErrTokenInvalid means a join token is unknown, used, revoked or
	// expired. The caller isn't told which.
	ErrTokenInvalid = errors.New("enroll: the join token is not valid")
	// ErrTokenKind means a join token is for another kind of agent, such
	// as a host token given to /agent/join.
	ErrTokenKind = errors.New("enroll: the join token is for another kind of agent")
	// ErrCertInvalid means a client certificate is unknown, revoked,
	// expired or doesn't name its agent.
	ErrCertInvalid = errors.New("enroll: the certificate is not valid")
	// ErrNotNewest means a renewal came from a certificate that was
	// already replaced.
	ErrNotNewest = errors.New("enroll: only the agent's newest certificate can renew")
	// ErrTooSoon means a renewal came within MinRenewInterval of the
	// last certificate.
	ErrTooSoon = errors.New("enroll: the certificate was issued too recently to renew")
	// ErrTooManyTokens means the creator has MaxHostTokensPerUser host
	// join tokens that can still be used.
	ErrTooManyTokens = errors.New("enroll: too many host join tokens")
	// ErrNotFound means there is no join token with the id.
	ErrNotFound = errors.New("enroll: no such join token")
	// ErrHostName means the name a host enrolls with isn't one.
	ErrHostName = errors.New("enroll: the host's name is not valid")
	// ErrHostNameTaken means a live host has the name a host enrolls
	// with.
	ErrHostNameTaken = errors.New("enroll: another host has that name")
	// ErrTokenNameTaken means a live host has the name the join token
	// gives its host, which no other name replaces.
	ErrTokenNameTaken = errors.New("enroll: another host has the name in the join token")
	// ErrEnrolled means the agent holds another host's identity than the
	// one the join token enrolls.
	ErrEnrolled = errors.New("enroll: the agent is another host's")
)

// HostFacts are what a host's agent says of the host as it enrolls.
type HostFacts struct {
	// Name is the host's name, unless the join token gives one.
	Name string
	// OS, Arch and Hostname become the agent's labels (§7.35.8).
	OS, Arch, Hostname string
	// HostID is the host whose identity the agent already holds, if any:
	// only a token for that host is taken.
	HostID string
	// Accounts are those an agent made on the machine for users
	// (§7.35.3), as when it was registered before.
	Accounts []MadeAccount
}

// MadeAccount is an account a host's agent says it made.
type MadeAccount struct {
	Login string
	UID   int
}

// EnrolledHost is the host an agent enrolled.
type EnrolledHost struct{ ID, Name string }

// HostEnroller adds hosts: *hosts.Service.
type HostEnroller interface {
	// EnrollHostTx adds, inside tx, the host t enrolls, or finds the one
	// it enrolls again, once it has checked that t's creator may still
	// enroll it. It refuses with ErrTokenInvalid, ErrHostName,
	// ErrHostNameTaken or ErrTokenNameTaken.
	EnrollHostTx(ctx context.Context, tx *sql.Tx, t Token, f HostFacts) (EnrolledHost, error)
}

// Options configures a Service.
type Options struct {
	Store    *store.Store
	Recorder *audit.Recorder
	PKI      *pki.PKI
	Clock    clock.Clock
	Logger   *slog.Logger
	// Revoked, when set, is called with the serials of certificates
	// once their revocation is committed, so connections made with
	// them, such as tunnels, can be closed: a revoked certificate's
	// requests already fail, but a tunnel is one long request.
	Revoked func(serials []string)
	// Hosts adds the hosts Enroll enrolls. Required for Enroll.
	Hosts HostEnroller
	// HostGone says whether the host with the id was deregistered after a
	// certificate was issued, and whether the homes of the accounts its
	// agent made go too, and keeps what the agent undid there, unless did is
	// nil. No host was when it is nil.
	HostGone HostGone
}

// Service issues join tokens and agent certificates.
type Service struct {
	st    *store.Store
	rec   *audit.Recorder
	pki   *pki.PKI
	clock clock.Clock
	log   *slog.Logger
	// revoked is Options.Revoked.
	revoked func(serials []string)
	// hosts is Options.Hosts.
	hosts HostEnroller
	// hostGone is Options.HostGone.
	hostGone HostGone
	// joined is OnServerJoin's.
	joined func(ctx context.Context, tx *sql.Tx, id string) error
	// refusals count the names taken that each host token was refused
	// for (MaxNameRefusals).
	refusalsMu sync.Mutex
	refusals   map[string]refusals
	// purged, when set, is called after each of Run's purges.
	purged func()
}

// New returns a Service.
func New(o Options) *Service {
	s := &Service{st: o.Store, rec: o.Recorder, pki: o.PKI, clock: o.Clock, log: o.Logger, revoked: o.Revoked, hosts: o.Hosts, hostGone: o.HostGone}
	if s.clock == nil {
		s.clock = clock.New()
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	return s
}

// OnServerJoin has fn run inside the transaction of each server agent's
// Join, once the certificates the server had are revoked: what an agent
// of theirs said of the server is of no use to the one that joins, when
// that is another instance's. An error refuses the join and leaves its
// token usable. Set it before Join is called.
func (s *Service) OnServerJoin(fn func(ctx context.Context, tx *sql.Tx, id string) error) {
	s.joined = fn
}

// NewToken is a join token to create.
type NewToken struct {
	// Kind is pki.KindVM or pki.KindHost.
	Kind string
	// TargetID is the server a vm token is for, or the enrolled host a
	// host token enrolls again.
	TargetID string
	// ProfileID and Labels are what a host enrolls with.
	ProfileID string
	Labels    map[string]string
	// HostName is the name an admin gives the host a host token
	// enrolls, or "" for the one its agent sends.
	HostName string
	// ConfirmEnforcement says that an admin confirmed in advance that the
	// gateway may become the only way in to the host.
	ConfirmEnforcement bool
}

// Token is a stored join token, without its value.
type Token struct {
	ID        string
	Kind      string
	TargetID  string
	ProfileID string
	Labels    map[string]string
	HostName  string
	// ConfirmEnforcement is NewToken's.
	ConfirmEnforcement bool

	CreatedBy string
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedAt    time.Time
	UsedBy    string
	RevokedAt time.Time
}

// hashToken is a token's stored hash.
func hashToken(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// tokenShaped reports whether s looks like a join token.
func tokenShaped(s string) bool {
	rest, ok := strings.CutPrefix(s, TokenPrefix)
	if !ok || len(rest) != tokenHexLen {
		return false
	}
	_, err := hex.DecodeString(rest)
	return err == nil && strings.ToLower(rest) == rest
}

// CreateToken makes a join token, valid for TokenTTL, and returns its
// value, which is shown only now, with the stored token. The actor in
// ctx is its creator. It is audited as join_token.create.
func (s *Service) CreateToken(ctx context.Context, n NewToken) (value string, t Token, err error) {
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		value, t, err = s.CreateTokenTx(ctx, tx, n)
		return err
	})
	if err != nil {
		return "", Token{}, fmt.Errorf("enroll: creating a join token: %w", err)
	}
	return value, t, nil
}

// CreateTokenTx is CreateToken inside tx, so what the token names can be
// checked in the same transaction. A user with MaxHostTokensPerUser
// usable host tokens gets ErrTooManyTokens.
func (s *Service) CreateTokenTx(ctx context.Context, tx *sql.Tx, n NewToken) (string, Token, error) {
	if err := n.check(); err != nil {
		return "", Token{}, err
	}
	b := make([]byte, tokenHexLen/2)
	_, _ = rand.Read(b)
	value := TokenPrefix + hex.EncodeToString(b)
	now := s.clock.Now().UTC()
	actor := audit.ActorFrom(ctx)
	t := Token{ID: rand.Text(), Kind: n.Kind, TargetID: n.TargetID, ProfileID: n.ProfileID, Labels: n.Labels, HostName: n.HostName,
		ConfirmEnforcement: n.ConfirmEnforcement, CreatedBy: actorRef(actor), CreatedAt: now, ExpiresAt: now.Add(TokenTTL)}
	var labels sql.NullString
	if n.Kind == pki.KindHost {
		if t.Labels == nil {
			t.Labels = map[string]string{}
		}
		lb, _ := json.Marshal(t.Labels)
		labels = sql.NullString{String: string(lb), Valid: true}
		var made int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM join_tokens WHERE kind = ? AND created_by = ? AND used_at IS NULL
			AND revoked_at IS NULL AND expires_at > ?`, pki.KindHost, t.CreatedBy, now).Scan(&made); err != nil {
			return "", Token{}, err
		}
		if made >= MaxHostTokensPerUser {
			return "", Token{}, ErrTooManyTokens
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO join_tokens (id, token_hash, kind, target_id, profile_id, labels,
		host_name, confirm_enforcement, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.ID, hashToken(value), t.Kind, nullStr(t.TargetID), nullStr(t.ProfileID), labels, nullStr(t.HostName), t.ConfirmEnforcement,
		t.CreatedBy, t.CreatedAt, t.ExpiresAt); err != nil {
		return "", Token{}, err
	}
	return value, t, s.rec.RecordTx(ctx, tx, audit.Entry{Action: "join_token.create", Target: tokenTarget(t),
		Details: tokenDetails(t)})
}

// UsableHostTokens lists the host join tokens that can still be used,
// newest first, without their values.
func (s *Service) UsableHostTokens(ctx context.Context) ([]Token, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT `+joinColumns+` FROM join_tokens WHERE kind = ? AND used_at IS NULL
		AND revoked_at IS NULL AND expires_at > ? ORDER BY created_at DESC, id`, pki.KindHost, s.clock.Now().UTC())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Token
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (n NewToken) check() error {
	switch n.Kind {
	case pki.KindVM:
		if !(pki.Identity{Kind: n.Kind, ID: n.TargetID}).Valid() || n.ProfileID != "" || n.Labels != nil || n.HostName != "" || n.ConfirmEnforcement {
			return errors.New("enroll: a vm join token needs a server id, and no profile, labels, host name or confirmation")
		}
	case pki.KindHost:
		if n.ProfileID == "" || (n.TargetID != "" && !(pki.Identity{Kind: n.Kind, ID: n.TargetID}).Valid()) {
			return errors.New("enroll: a host join token needs a profile, and a valid host id if any")
		}
	default:
		return fmt.Errorf("enroll: %q is not a kind of join token", n.Kind)
	}
	return nil
}

// actorRef names an actor in created_by: a user's id, or system.
func actorRef(a audit.Actor) string {
	if a.ID != "" {
		return a.ID
	}
	return a.Kind
}

func nullStr(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

func tokenTarget(t Token) audit.Target {
	return audit.Target{Type: "join_token", ID: t.ID}
}

func tokenDetails(t Token) map[string]any {
	d := map[string]any{"kind": t.Kind, "expires_at": t.ExpiresAt.Format(time.RFC3339)}
	if t.TargetID != "" {
		d["target_id"] = t.TargetID
	}
	if t.ProfileID != "" {
		d["profile_id"] = t.ProfileID
		d["labels"] = t.Labels
	}
	if t.HostName != "" {
		d["host_name"] = t.HostName
	}
	if t.ConfirmEnforcement {
		d["confirm_enforcement"] = true
	}
	return d
}

// GetToken returns the join token with the id.
func (s *Service) GetToken(ctx context.Context, id string) (Token, error) {
	row := s.st.ReadDB().QueryRowContext(ctx, `SELECT `+joinColumns+` FROM join_tokens WHERE id = ?`, id)
	t, err := scanToken(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Token{}, ErrNotFound
	}
	return t, err
}

const joinColumns = `id, kind, coalesce(target_id, ''), coalesce(profile_id, ''), labels, coalesce(host_name, ''), confirm_enforcement, created_by, created_at,
	expires_at, used_at, coalesce(used_by, ''), revoked_at`

type scanner interface{ Scan(dest ...any) error }

func scanToken(r scanner) (Token, error) {
	var t Token
	var labels sql.NullString
	var used, revoked sql.NullTime
	if err := r.Scan(&t.ID, &t.Kind, &t.TargetID, &t.ProfileID, &labels, &t.HostName, &t.ConfirmEnforcement, &t.CreatedBy, &t.CreatedAt, &t.ExpiresAt,
		&used, &t.UsedBy, &revoked); err != nil {
		return Token{}, err
	}
	if labels.Valid {
		_ = json.Unmarshal([]byte(labels.String), &t.Labels)
	}
	t.UsedAt, t.RevokedAt = used.Time, revoked.Time
	return t, nil
}

// RevokeToken revokes an unused join token, audited as
// join_token.revoke. Revoking one already used, revoked or expired
// changes nothing and is not an error.
func (s *Service) RevokeToken(ctx context.Context, id string) error {
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		t, err := scanToken(tx.QueryRowContext(ctx, `SELECT `+joinColumns+` FROM join_tokens WHERE id = ?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !t.UsedAt.IsZero() || !t.RevokedAt.IsZero() || !s.clock.Now().Before(t.ExpiresAt) {
			return nil
		}
		return s.revokeTokenTx(ctx, tx, t, "")
	})
}

// refusals is how often a token was refused, and until when it matters.
type refusals struct {
	n     int
	until time.Time
}

// nameRefused counts a refusal of t because another host has the name,
// and revokes it at MaxNameRefusals.
func (s *Service) nameRefused(ctx context.Context, t Token) {
	now := s.clock.Now()
	s.refusalsMu.Lock()
	maps.DeleteFunc(s.refusals, func(_ string, r refusals) bool { return !now.Before(r.until) })
	r := refusals{n: s.refusals[t.ID].n + 1, until: t.ExpiresAt}
	if s.refusals == nil {
		s.refusals = map[string]refusals{}
	}
	s.refusals[t.ID] = r
	s.refusalsMu.Unlock()
	if r.n < MaxNameRefusals {
		return
	}
	if err := s.st.Tx(ctx, func(tx *sql.Tx) error { return s.revokeTokenTx(ctx, tx, t, "too many names refused") }); err != nil {
		s.log.Error("enroll: revoking a join token refused too often", slog.String("token", t.ID), slog.String("error", err.Error()))
	}
}

// RevokeHostTokensBy revokes the host join tokens the user made that can
// still be used, as when the user is disabled, with the reason in the
// audit entries, and returns how many.
func (s *Service) RevokeHostTokensBy(ctx context.Context, userID, reason string) (int, error) {
	var n int
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		n, err = s.revokeTokensTx(ctx, tx, pki.KindHost, nil, userID, "", reason)
		return err
	})
	return n, err
}

// revokeTokenTx revokes a usable token and audits it, with the reason
// when there is one.
func (s *Service) revokeTokenTx(ctx context.Context, tx *sql.Tx, t Token, reason string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE join_tokens SET revoked_at = ? WHERE id = ?`, s.clock.Now().UTC(), t.ID); err != nil {
		return err
	}
	d := tokenDetails(t)
	if reason != "" {
		d["reason"] = reason
	}
	return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "join_token.revoke", Target: tokenTarget(t), Details: d})
}

// RevokeTokensFor revokes the unused join tokens of a server, each
// audited as join_token.revoke, and returns how many it revoked.
func (s *Service) RevokeTokensFor(ctx context.Context, kind, targetID string) (int, error) {
	var n int
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		n, err = s.revokeTokensTx(ctx, tx, kind, targetID, nil, "", "")
		return err
	})
	return n, err
}

// revokeTokensTx revokes the tokens of the kind for the target or by the
// creator, nil for either to match none, but the one with the id keep,
// that are still usable inside tx, so one used meanwhile is neither
// revoked nor counted.
func (s *Service) revokeTokensTx(ctx context.Context, tx *sql.Tx, kind string, target, creator any, keep, reason string) (int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT `+joinColumns+` FROM join_tokens WHERE kind = ? AND (target_id = ? OR created_by = ?)
		AND id != ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ? ORDER BY id`, kind, target, creator, keep, s.clock.Now().UTC())
	if err != nil {
		return 0, err
	}
	var tokens []Token
	for rows.Next() {
		// The columns are the table's, so Scan can't fail.
		t, _ := scanToken(rows)
		tokens = append(tokens, t)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	for _, t := range tokens {
		if err := s.revokeTokenTx(ctx, tx, t, reason); err != nil {
			return 0, err
		}
	}
	return len(tokens), nil
}

// RevokeServer revokes a server's unused join tokens and then its
// certificates (reason terminated), in one transaction, as when the
// server is terminated, and returns how many of each it revoked.
func (s *Service) RevokeServer(ctx context.Context, id string) (tokens, certs int, err error) {
	var serials []string
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if tokens, err = s.revokeTokensTx(ctx, tx, pki.KindVM, id, nil, "", ""); err != nil {
			return err
		}
		serials, err = s.revokeAgentTx(ctx, tx, pki.Identity{Kind: pki.KindVM, ID: id}, ReasonTerminated)
		return err
	})
	if err != nil {
		return 0, 0, err
	}
	s.notifyRevoked(serials)
	return tokens, len(serials), nil
}

// RevokeHostTx revokes, inside tx, a host's usable join tokens and then
// its certificates (reason deregistered), as when the host is
// deregistered, and returns how many of each. Call the returned func
// once tx commits.
func (s *Service) RevokeHostTx(ctx context.Context, tx *sql.Tx, id string) (tokens, certs int, notify func(), err error) {
	if tokens, err = s.revokeTokensTx(ctx, tx, pki.KindHost, id, nil, "", ""); err != nil {
		return 0, 0, nil, err
	}
	serials, err := s.revokeAgentTx(ctx, tx, pki.Identity{Kind: pki.KindHost, ID: id}, ReasonDeregistered)
	if err != nil {
		return 0, 0, nil, err
	}
	return tokens, len(serials), func() { s.notifyRevoked(serials) }, nil
}

// renewedCerts is the recursive table "certs" of the serials of the
// certificates that come from a join token, directly or by renewal.
const renewedCerts = `WITH RECURSIVE certs(serial) AS (
	SELECT serial FROM agent_certs WHERE join_token_id = ?
	UNION SELECT c.replaced_by FROM agent_certs c JOIN certs k ON c.serial = k.serial WHERE c.replaced_by IS NOT NULL) `

// RevokeReplacedTx revokes, inside tx, the server's certificates that
// don't come from the join token tokenID, directly or by renewal, and its
// other unused join tokens (reason replaced), as when a create retry made
// or found the instance of that token and another attempt's is no longer
// the server's. Call the returned func once tx commits.
func (s *Service) RevokeReplacedTx(ctx context.Context, tx *sql.Tx, id, tokenID string) (func(), error) {
	if _, err := s.revokeTokensTx(ctx, tx, pki.KindVM, id, nil, tokenID, ReasonReplaced); err != nil {
		return nil, err
	}
	serials, err := queryStrings(ctx, tx, renewedCerts+`SELECT serial FROM agent_certs WHERE agent_kind = ? AND agent_id = ?
		AND revoked_at IS NULL AND serial NOT IN (SELECT serial FROM certs)`, tokenID, pki.KindVM, id)
	if err != nil {
		return nil, err
	}
	agent := pki.Identity{Kind: pki.KindVM, ID: id}
	now := s.clock.Now().UTC()
	for _, serial := range serials {
		if _, err := tx.ExecContext(ctx, `UPDATE agent_certs SET revoked_at = ?, revoke_reason = ? WHERE serial = ?`,
			now, ReasonReplaced, serial); err != nil {
			return nil, err
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "agent_cert.revoke", Target: certTarget(serial),
			Details: map[string]any{"agent": agent.String(), "reason": ReasonReplaced}}); err != nil {
			return nil, err
		}
	}
	return func() { s.notifyRevoked(serials) }, nil
}

// HasValidCert reports whether the agent holds a certificate that isn't
// revoked and stays valid for at least margin more, which it can still
// connect with.
func (s *Service) HasValidCert(ctx context.Context, id pki.Identity, margin time.Duration) (bool, error) {
	var n int
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT count(*) FROM agent_certs WHERE agent_kind = ? AND agent_id = ?
		AND revoked_at IS NULL AND not_after > ?`, id.Kind, id.ID, s.clock.Now().UTC().Add(margin)).Scan(&n)
	return n > 0, err
}

// JoinTokenOfTx returns, inside tx, the id of the join token the
// certificate with serial comes from, directly or through its renewals,
// or "" when there is none, as for a host's or an unknown certificate.
func (s *Service) JoinTokenOfTx(ctx context.Context, tx *sql.Tx, serial string) (string, error) {
	tokens, err := queryStrings(ctx, tx, `WITH RECURSIVE chain(serial, token) AS (
			SELECT serial, join_token_id FROM agent_certs WHERE serial = ?
			UNION SELECT c.serial, c.join_token_id FROM agent_certs c JOIN chain ch ON c.replaced_by = ch.serial)
		SELECT token FROM chain WHERE token IS NOT NULL LIMIT 1`, serial)
	if err != nil || len(tokens) == 0 {
		return "", err
	}
	return tokens[0], nil
}

// ReplacedTx returns ErrCertInvalid, inside tx, when the certificate with
// serial was revoked, but for a renewal, which leaves the same agent: then
// the one that replaced it last counts. What the agent asked for before
// that, and only sent whole after, is no longer the server's.
func (s *Service) ReplacedTx(ctx context.Context, tx *sql.Tx, serial string) error {
	serials, err := queryStrings(ctx, tx, `WITH RECURSIVE chain(serial) AS (SELECT ?
			UNION SELECT c.replaced_by FROM agent_certs c JOIN chain ch ON c.serial = ch.serial WHERE c.replaced_by IS NOT NULL)
		SELECT serial FROM agent_certs WHERE serial IN (SELECT serial FROM chain) AND revoked_at IS NOT NULL AND revoke_reason != ?`,
		serial, ReasonRenewed)
	if err == nil && len(serials) > 0 {
		return ErrCertInvalid
	}
	return err
}

// ServerToken reports whether tokenID is a join token made for the server
// id, and whether an agent can still be the server's by it: it can join
// with the token, or has a valid certificate that comes from it.
func (s *Service) ServerToken(ctx context.Context, id, tokenID string) (made, works bool, err error) {
	now := s.clock.Now().UTC()
	err = s.st.ReadDB().QueryRowContext(ctx, renewedCerts+`SELECT
		EXISTS (SELECT 1 FROM join_tokens WHERE id = ? AND kind = ? AND target_id = ?),
		EXISTS (SELECT 1 FROM join_tokens WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?) OR
		EXISTS (SELECT 1 FROM agent_certs WHERE serial IN (SELECT serial FROM certs) AND revoked_at IS NULL AND not_after > ?)`,
		tokenID, tokenID, pki.KindVM, id, tokenID, now, now).Scan(&made, &works)
	return made, made && works, err
}

// querier is a *sql.DB or a *sql.Tx.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// queryStrings returns the one text column of a query's rows.
func queryStrings(ctx context.Context, q querier, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var v string
		// The column is TEXT NOT NULL, so Scan can't fail.
		_ = rows.Scan(&v)
		out = append(out, v)
	}
	return out, rows.Err()
}

// Enrollment is what an agent gets for its join token: its identity, its
// certificate and the CA that issued it, and a host's name.
type Enrollment struct {
	Identity pki.Identity
	HostName string
	Cert     pki.AgentCert
	CAPEM    []byte
}

// Join exchanges a server's join token and the agent's certificate
// request for the server's certificate. The token is used up, and any
// certificate the server had is revoked (reason rejoined), so a server
// that joins again, as after its certificate expired while it was
// stopped (§7.4.5), keeps one identity. A refused token is audited as a
// failed join_token.use, without saying why to the caller, and is
// refused from the read database, without a write transaction; a token
// that passes is checked again inside the transaction.
func (s *Service) Join(ctx context.Context, value string, csr *x509.CertificateRequest) (Enrollment, error) {
	if _, err := s.usable(ctx, s.st.ReadDB(), value, pki.KindVM); err != nil {
		return Enrollment{}, err
	}
	var e Enrollment
	var revoked []string
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		t, err := s.usable(ctx, tx, value, pki.KindVM)
		if err != nil {
			return err
		}
		id := pki.Identity{Kind: t.Kind, ID: t.TargetID}
		srv, err := readServer(ctx, tx, t.TargetID)
		if err != nil {
			return err
		}
		if srv.gone() {
			// RevokeServer revokes the token in the transaction that
			// follows the state change, so this closes the gap between.
			s.recordFailure(ctx, "join_token.use", tokenTarget(t), "server terminated")
			return ErrTokenInvalid
		}
		ctx := audit.WithActor(ctx, agentActor(id))
		if ip := audit.RequestFrom(ctx).ClientIP; ip != "" && len(srv.addresses) > 0 && !slices.Contains(srv.addresses, ip) {
			// Not refused: behind NAT or on a private network the agent
			// joins from an address its provider doesn't report.
			if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "agent.join_address_mismatch", Target: tokenTarget(t),
				Details: map[string]any{"client_ip": ip, "addresses": srv.addresses}}); err != nil {
				return err
			}
		}
		if e, revoked, err = s.useTx(ctx, tx, t, id, csr); err != nil || s.joined == nil {
			return err
		}
		return s.joined(ctx, tx, t.TargetID)
	})
	if err != nil {
		return Enrollment{}, err
	}
	s.notifyRevoked(revoked)
	return e, nil
}

// useTx uses up t for the agent id: it audits the use, revokes the
// certificates the agent had (reason rejoined), whose serials it
// returns, and issues it one.
func (s *Service) useTx(ctx context.Context, tx *sql.Tx, t Token, id pki.Identity, csr *x509.CertificateRequest) (Enrollment, []string, error) {
	if _, err := tx.ExecContext(ctx, `UPDATE join_tokens SET used_at = ?, used_by = ? WHERE id = ?`, s.clock.Now().UTC(), id.String(), t.ID); err != nil {
		return Enrollment{}, nil, err
	}
	if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "join_token.use", Target: tokenTarget(t), Details: tokenDetails(t)}); err != nil {
		return Enrollment{}, nil, err
	}
	revoked, err := s.revokeAgentTx(ctx, tx, id, ReasonRejoined)
	if err != nil {
		return Enrollment{}, nil, err
	}
	var details map[string]any
	if len(revoked) > 0 {
		details = map[string]any{"replaces": revoked}
	}
	cert, err := s.issueTx(ctx, tx, id, t.ID, csr, "agent_cert.issue", details)
	if err != nil {
		return Enrollment{}, nil, err
	}
	return Enrollment{Identity: id, Cert: cert, CAPEM: s.pki.TLSCAPEM()}, revoked, nil
}

// Enroll exchanges a host's join token and the agent's certificate
// request for the host's certificate (§7.35.1), adding the host, or, for
// a token that names one, enrolling it again, which revokes the
// certificates it had. A refusal of the host's name leaves the token
// usable, so the agent can enroll with another name, up to
// MaxNameRefusals times. An agent that holds a host's identity is refused
// every token but one for that host (ErrEnrolled), which stays usable.
// Refusals are audited and checked as Join's are.
func (s *Service) Enroll(ctx context.Context, value string, csr *x509.CertificateRequest, f HostFacts) (Enrollment, error) {
	t, err := s.usable(ctx, s.st.ReadDB(), value, pki.KindHost)
	if err != nil {
		return Enrollment{}, err
	}
	var e Enrollment
	var revoked []string
	why := ""
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		t, err := s.usable(ctx, tx, value, pki.KindHost)
		if err != nil {
			return err
		}
		if f.HostID != "" && t.TargetID != f.HostID {
			why = ErrEnrolled.Error()
			return ErrEnrolled
		}
		host, err := s.hosts.EnrollHostTx(ctx, tx, t, f)
		if err != nil {
			why = err.Error()
			return err
		}
		id := pki.Identity{Kind: pki.KindHost, ID: host.ID}
		e, revoked, err = s.useTx(audit.WithActor(ctx, agentActor(id)), tx, t, id, csr)
		e.HostName = host.Name
		return err
	})
	if err != nil {
		if why != "" {
			s.recordFailure(ctx, "join_token.use", tokenTarget(t), why)
		}
		if errors.Is(err, ErrHostNameTaken) || errors.Is(err, ErrTokenNameTaken) {
			s.nameRefused(ctx, t)
		}
		return Enrollment{}, err
	}
	s.notifyRevoked(revoked)
	return e, nil
}

// joiningServer is what Join checks of the server a token is for.
type joiningServer struct {
	state string
	// addresses are the ones its provider reported (§7.4.1), if any.
	addresses []string
}

// gone reports whether the server is terminating or terminated, which no
// agent may join.
func (j joiningServer) gone() bool { return j.state == "terminating" || j.state == "terminated" }

// readServer reads the server id. A server without a row joins as
// before, with no addresses to check.
func readServer(ctx context.Context, q rowQuerier, id string) (joiningServer, error) {
	var j joiningServer
	var addrs sql.NullString
	err := q.QueryRowContext(ctx, `SELECT state, addresses FROM vms WHERE id = ?`, id).Scan(&j.state, &addrs)
	if errors.Is(err, sql.ErrNoRows) {
		return joiningServer{}, nil
	}
	if err != nil {
		return joiningServer{}, err
	}
	var a struct {
		Public  []string `json:"public"`
		Private []string `json:"private"`
	}
	// The column holds what the provider returned, checked by the
	// provider service; anything else counts as no addresses.
	_ = json.Unmarshal([]byte(addrs.String), &a)
	j.addresses = append(a.Public, a.Private...)
	return j, nil
}

// rowQuerier is a *sql.DB or a *sql.Tx.
type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// usable returns the usable vm token with the value, or audits why the
// token is refused, naming it when it was found.
func (s *Service) usable(ctx context.Context, q rowQuerier, value, kind string) (Token, error) {
	t, why, err := s.redeem(ctx, q, value)
	if err == nil && t.Kind != kind {
		why, err = "kind "+t.Kind, ErrTokenKind
	}
	if why != "" {
		s.recordFailure(ctx, "join_token.use", audit.Target{Type: "join_token", ID: t.ID}, why)
	}
	return t, err
}

// redeem finds a usable token by value. why says why one isn't, for the
// audit entry, with the token when it was found.
func (s *Service) redeem(ctx context.Context, q rowQuerier, value string) (Token, string, error) {
	if !tokenShaped(value) {
		return Token{}, "malformed", ErrTokenInvalid
	}
	// The lookup is by the SHA-256 of a 256-bit random value, so its
	// timing tells nothing about a stored token.
	t, err := scanToken(q.QueryRowContext(ctx, `SELECT `+joinColumns+` FROM join_tokens WHERE token_hash = ?`, hashToken(value)))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return Token{}, "unknown", ErrTokenInvalid
	case err != nil:
		return Token{}, "", err
	case !t.UsedAt.IsZero():
		return t, "used", ErrTokenInvalid
	case !t.RevokedAt.IsZero():
		return t, "revoked", ErrTokenInvalid
	case !s.clock.Now().Before(t.ExpiresAt):
		return t, "expired", ErrTokenInvalid
	}
	return t, "", nil
}

// recordFailure audits a refusal. Inside a write request it names the
// request's entry, which the audit middleware records once as failed;
// outside one it records an entry of its own.
func (s *Service) recordFailure(ctx context.Context, action string, target audit.Target, reason string) {
	details := map[string]any{"reason": reason}
	if audit.InWriteRequest(ctx) {
		audit.Annotate(ctx, action, target, details)
		return
	}
	// A failure entry goes to the recorder's queue, so Record returns
	// no error for it.
	_ = s.rec.Record(ctx, audit.Entry{Action: action, Outcome: audit.OutcomeFailure, Target: target, Details: details})
}

func agentActor(id pki.Identity) audit.Actor {
	return audit.Actor{Kind: audit.KindAgent, ID: id.ID, Name: id.String()}
}

func certTarget(serial string) audit.Target { return audit.Target{Type: "agent_cert", ID: serial} }

// issueTx signs a certificate for the agent, stores it and audits it.
func (s *Service) issueTx(ctx context.Context, tx *sql.Tx, id pki.Identity, tokenID string, csr *x509.CertificateRequest,
	action string, details map[string]any) (pki.AgentCert, error) {
	cert, err := s.pki.IssueAgent(id, csr)
	if err != nil {
		return pki.AgentCert{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO agent_certs (serial, agent_kind, agent_id, join_token_id, not_before,
		not_after, issued_at, client_ip) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, cert.Serial, id.Kind, id.ID, nullStr(tokenID),
		cert.NotBefore, cert.NotAfter, s.clock.Now().UTC(), nullStr(audit.RequestFrom(ctx).ClientIP)); err != nil {
		return pki.AgentCert{}, err
	}
	d := map[string]any{"agent": id.String(), "not_after": cert.NotAfter.Format(time.RFC3339)}
	for k, v := range details {
		d[k] = v
	}
	return cert, s.rec.RecordTx(ctx, tx, audit.Entry{Action: action, Target: certTarget(cert.Serial), Details: d})
}

// Agent is an authenticated agent: who it is and the certificate it
// presented.
type Agent struct {
	Identity pki.Identity
	Serial   string
	NotAfter time.Time
}

// Authenticate checks a client certificate the agent listener verified
// against the TLS CA: it must name an agent and be a stored certificate
// of that agent, unrevoked and unexpired.
func (s *Service) Authenticate(ctx context.Context, c *x509.Certificate) (Agent, error) {
	id, err := pki.AgentIdentity(c)
	if err != nil {
		return Agent{}, ErrCertInvalid
	}
	serial := pki.SerialString(c.SerialNumber.Bytes())
	var kind, agentID string
	var notAfter time.Time
	var revoked sql.NullTime
	err = s.st.ReadDB().QueryRowContext(ctx, `SELECT agent_kind, agent_id, not_after, revoked_at FROM agent_certs WHERE serial = ?`,
		serial).Scan(&kind, &agentID, &notAfter, &revoked)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return Agent{}, ErrCertInvalid
	case err != nil:
		return Agent{}, err
	case kind != id.Kind || agentID != id.ID || revoked.Valid || !s.clock.Now().Before(notAfter):
		return Agent{}, ErrCertInvalid
	}
	return Agent{Identity: id, Serial: serial, NotAfter: notAfter}, nil
}

// Renew issues the agent a new certificate for csr in place of the one
// it authenticated with, which must be its newest and at least
// MinRenewInterval old, and revokes the old one (reason renewed).
// Audited as agent_cert.renew, and a refusal as a failed one.
func (s *Service) Renew(ctx context.Context, a Agent, csr *x509.CertificateRequest) (pki.AgentCert, error) {
	ctx = audit.WithActor(ctx, agentActor(a.Identity))
	var cert pki.AgentCert
	var reason string
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		var newest, lastIP string
		var issued time.Time
		if err := tx.QueryRowContext(ctx, `SELECT serial, issued_at, coalesce(client_ip, '') FROM agent_certs
			WHERE agent_kind = ? AND agent_id = ? AND revoked_at IS NULL ORDER BY issued_at DESC, rowid DESC LIMIT 1`,
			a.Identity.Kind, a.Identity.ID).Scan(&newest, &issued, &lastIP); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				reason = "revoked"
				return ErrCertInvalid
			}
			return err
		}
		switch {
		case newest != a.Serial:
			reason = "not newest"
			return ErrNotNewest
		case s.clock.Since(issued) < MinRenewInterval:
			reason = "too soon"
			return ErrTooSoon
		}
		// A terminating server's agent, kept only to unmount its network
		// home (§7.9.6), renews nothing.
		if a.Identity.Kind == pki.KindVM {
			srv, err := readServer(ctx, tx, a.Identity.ID)
			if err != nil {
				return err
			}
			if srv.gone() {
				reason = "server terminating"
				return ErrCertInvalid
			}
		}
		var err error
		cert, err = s.issueTx(ctx, tx, a.Identity, "", csr, "agent_cert.renew", map[string]any{"replaces": a.Serial})
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE agent_certs SET revoked_at = ?, revoke_reason = ?, replaced_by = ? WHERE serial = ?`,
			s.clock.Now().UTC(), ReasonRenewed, cert.Serial, a.Serial); err != nil {
			return err
		}
		return s.addressChangeTx(ctx, tx, a, cert.Serial, lastIP)
	})
	if reason != "" {
		s.recordFailure(ctx, "agent_cert.renew", certTarget(a.Serial), reason)
	}
	if err != nil {
		return pki.AgentCert{}, err
	}
	s.notifyRevoked([]string{a.Serial})
	return cert, nil
}

// addressChangeTx audits a renewal from another address than the one
// that got the certificate it replaces, as agent_cert.address_change:
// whoever renews first with a copied certificate locks the real agent
// out, so a renewal from a new address is worth an admin's look.
func (s *Service) addressChangeTx(ctx context.Context, tx *sql.Tx, a Agent, serial, lastIP string) error {
	ip := audit.RequestFrom(ctx).ClientIP
	if ip == "" || lastIP == "" || ip == lastIP {
		return nil
	}
	return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "agent_cert.address_change", Target: certTarget(serial),
		Details: map[string]any{"agent": a.Identity.String(), "replaces": a.Serial, "previous_ip": lastIP, "client_ip": ip}})
}

// RevokeAgent revokes every certificate of the agent that isn't revoked
// yet, as when its host is deregistered (RevokeServer does a server's), each
// audited as agent_cert.revoke, and returns how many.
func (s *Service) RevokeAgent(ctx context.Context, id pki.Identity, reason string) (int, error) {
	var serials []string
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		serials, err = s.revokeAgentTx(ctx, tx, id, reason)
		return err
	})
	if err != nil {
		return 0, err
	}
	s.notifyRevoked(serials)
	return len(serials), nil
}

// notifyRevoked tells Options.Revoked about committed revocations.
func (s *Service) notifyRevoked(serials []string) {
	if s.revoked != nil && len(serials) > 0 {
		s.revoked(serials)
	}
}

// revokeAgentTx revokes the agent's unrevoked certificates inside tx and
// returns their serials.
func (s *Service) revokeAgentTx(ctx context.Context, tx *sql.Tx, id pki.Identity, reason string) ([]string, error) {
	serials, err := queryStrings(ctx, tx, `SELECT serial FROM agent_certs WHERE agent_kind = ? AND agent_id = ? AND revoked_at IS NULL`,
		id.Kind, id.ID)
	if err != nil {
		return nil, err
	}
	now := s.clock.Now().UTC()
	for _, serial := range serials {
		if _, err := tx.ExecContext(ctx, `UPDATE agent_certs SET revoked_at = ?, revoke_reason = ? WHERE serial = ?`,
			now, reason, serial); err != nil {
			return nil, err
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "agent_cert.revoke", Target: certTarget(serial),
			Details: map[string]any{"agent": id.String(), "reason": reason}}); err != nil {
			return nil, err
		}
	}
	return serials, nil
}

// Purge deletes join tokens and certificates that expired more than
// Retention ago, and certificates a renewal replaced that expired more
// than RenewedRetention ago, so an agent's renewals keep a bounded
// number of rows. A deleted certificate's join token is carried to the
// one that replaced it, so the chain walks of RevokeReplacedTx and
// JoinTokenOfTx still find the token the agent's certificates come from.
func (s *Service) Purge(ctx context.Context) error {
	now := s.clock.Now().UTC()
	before, renewedBefore := now.Add(-Retention), now.Add(-RenewedRetention)
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM join_tokens WHERE expires_at < ?`, before); err != nil {
			return err
		}
		if err := carryTokens(ctx, tx, before, ReasonRenewed, renewedBefore); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM agent_certs WHERE `+purgeableCerts, before, ReasonRenewed, renewedBefore)
		return err
	})
}

// carryTokens gives the certificate that replaced each purgeable one,
// oldest first, the join token the replaced one comes from, when
// it has none of its own, so a chain whose start is deleted keeps its
// token on the oldest certificate left.
func carryTokens(ctx context.Context, tx *sql.Tx, args ...any) error {
	rows, err := tx.QueryContext(ctx, `SELECT serial, coalesce(join_token_id, ''), replaced_by FROM agent_certs
		WHERE replaced_by IS NOT NULL AND (`+purgeableCerts+`) ORDER BY issued_at, rowid`, args...)
	if err != nil {
		return err
	}
	type carry struct{ token, to string }
	var carries []carry
	// carried is the token each certificate gets from the one it
	// replaced, so it passes on along a chain deleted in one purge.
	carried := map[string]string{}
	for rows.Next() {
		var serial, token, to string
		// The columns are TEXT, coalesced or checked not null, so Scan
		// can't fail.
		_ = rows.Scan(&serial, &token, &to)
		if token == "" {
			token = carried[serial]
		}
		if token != "" {
			carried[to] = token
			carries = append(carries, carry{token, to})
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, c := range carries {
		if _, err := tx.ExecContext(ctx, `UPDATE agent_certs SET join_token_id = ? WHERE serial = ? AND join_token_id IS NULL`,
			c.token, c.to); err != nil {
			return err
		}
	}
	return nil
}

// Run purges every hour until ctx ends.
func (s *Service) Run(ctx context.Context) {
	t := s.clock.NewTicker(purgeInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C():
			if err := s.Purge(ctx); err != nil && ctx.Err() == nil {
				s.log.Error("enroll: purging expired tokens and certificates", slog.String("error", err.Error()))
			}
			if s.purged != nil {
				s.purged()
			}
		}
	}
}

// CAPEM returns the TLS CA's certificate, which agents trust.
func (s *Service) CAPEM() []byte { return s.pki.TLSCAPEM() }

// IssuedTo returns the client address a certificate was issued to, or
// "" when it isn't known.
func (s *Service) IssuedTo(ctx context.Context, serial string) (string, error) {
	var ip sql.NullString
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT client_ip FROM agent_certs WHERE serial = ?`, serial).Scan(&ip)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return ip.String, err
}
