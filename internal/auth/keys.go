package auth

import (
	"context"
	"crypto/rsa"
	"database/sql"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/audit"
)

// SSH key limits.
const (
	// MaxPublicKeyBytes bounds a public key line.
	MaxPublicKeyBytes = 8 << 10
	// MaxKeysPerUser bounds how many keys a user keeps.
	MaxKeysPerUser = 100
	// MinRSABits is the smallest RSA key accepted.
	MinRSABits = 2048
	// MaxKeyName is the longest name of an SSH key, in characters.
	MaxKeyName = 128
)

var (
	// ErrKeyExists means the key is already registered, to this user or
	// another: the gateway tells users apart by their keys.
	ErrKeyExists = errors.New("auth: the key is already registered")
	// ErrTooManyKeys means the user has MaxKeysPerUser keys.
	ErrTooManyKeys = errors.New("auth: too many keys")
)

// allowedKeyTypes are the key types users may register. DSA keys are
// refused, as OpenSSH does; certificates aren't keys of their own.
var allowedKeyTypes = map[string]bool{
	ssh.KeyAlgoED25519:    true,
	ssh.KeyAlgoSKED25519:  true,
	ssh.KeyAlgoECDSA256:   true,
	ssh.KeyAlgoECDSA384:   true,
	ssh.KeyAlgoECDSA521:   true,
	ssh.KeyAlgoSKECDSA256: true,
	ssh.KeyAlgoRSA:        true,
}

// SSHKey is a user's public key.
type SSHKey struct {
	ID     string
	UserID string
	// PublicKey is the key in authorized_keys form, without a comment.
	PublicKey   string
	Type        string
	Fingerprint string
	Name        string
	// CreatedVia is how the key was added: TokenViaSession in a password
	// session, TokenViaProxy signed in through the auth proxy, or
	// KeyViaUnknown before this was recorded.
	CreatedVia string
	CreatedAt  time.Time
}

// KeyViaUnknown is the CreatedVia of keys added before it was recorded.
const KeyViaUnknown = "unknown"

// keyColumns are the ssh_keys columns scanKey reads.
const keyColumns = `id, user_id, public_key, fingerprint, name, created_via, created_at`

// ParsePublicKey checks one public key line in authorized_keys form
// (type, base64 key and an optional comment, without options) and
// returns the key, its SHA256 fingerprint and the comment.
func ParsePublicKey(text string) (ssh.PublicKey, string, string, error) {
	bad := func(msg string) (ssh.PublicKey, string, string, error) {
		return nil, "", "", &InputError{Field: "public_key", Msg: msg}
	}
	text = strings.TrimSpace(text)
	if len(text) > MaxPublicKeyBytes {
		return bad("is too long")
	}
	pub, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(text))
	switch {
	case err != nil:
		return bad("must be one SSH public key, such as the contents of ~/.ssh/id_ed25519.pub")
	case len(options) > 0:
		return bad("must not carry authorized_keys options")
	case len(strings.TrimSpace(string(rest))) > 0:
		return bad("must be a single key")
	case !allowedKeyTypes[pub.Type()]:
		return bad("must be an Ed25519, ECDSA or RSA key (DSA keys and certificates aren't accepted)")
	}
	if ck, ok := pub.(ssh.CryptoPublicKey); ok {
		if rk, ok := ck.CryptoPublicKey().(*rsa.PublicKey); ok && rk.N.BitLen() < MinRSABits {
			return bad("must be an RSA key of at least 2048 bits")
		}
	}
	return pub, ssh.FingerprintSHA256(pub), comment, nil
}

func checkKeyName(v string) error {
	if utf8.RuneCountInString(v) > MaxKeyName || !utf8.ValidString(v) || strings.IndexFunc(v, unicode.IsControl) >= 0 {
		return &InputError{Field: "name", Msg: "must be at most 128 characters, without control characters"}
	}
	return nil
}

// AddKey registers a public key for the user with the id. The name
// defaults to the key's comment.
func (s *Service) AddKey(ctx context.Context, userID, text, name string) (SSHKey, error) {
	pub, fp, comment, err := ParsePublicKey(text)
	if err != nil {
		return SSHKey{}, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = strings.TrimSpace(comment)
	}
	if err := checkKeyName(name); err != nil {
		return SSHKey{}, err
	}
	k := SSHKey{ID: newID(), UserID: userID, Type: pub.Type(), Fingerprint: fp, Name: name, CreatedAt: s.clock.Now().UTC(),
		PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), CreatedVia: TokenViaSession}
	if p := FromContext(ctx); p != nil && p.Method == MethodProxy {
		k.CreatedVia = TokenViaProxy
	}
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM ssh_keys WHERE user_id = ?`, userID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxKeysPerUser {
			return ErrTooManyKeys
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO ssh_keys (id, user_id, public_key, fingerprint, name, created_via, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, k.ID, k.UserID, k.PublicKey, k.Fingerprint, nullString(k.Name), k.CreatedVia, k.CreatedAt)
		if isUnique(err) {
			return ErrKeyExists
		}
		if err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "ssh_key.create", Target: audit.Target{Type: "ssh_key", ID: k.ID, Name: k.Name},
			Details: map[string]any{"fingerprint": k.Fingerprint, "type": k.Type, "user_id": userID, "created_via": k.CreatedVia}})
	})
	if err == nil {
		s.keyAdded(userID)
	}
	return k, err
}

func scanKey(sc scanner) (SSHKey, error) {
	var k SSHKey
	var name sql.NullString
	if err := sc.Scan(&k.ID, &k.UserID, &k.PublicKey, &k.Fingerprint, &name, &k.CreatedVia, &k.CreatedAt); err != nil {
		return SSHKey{}, err
	}
	k.Name = name.String
	k.Type, _, _ = strings.Cut(k.PublicKey, " ")
	return k, nil
}

// ListKeys returns the user's keys, oldest first.
func (s *Service) ListKeys(ctx context.Context, userID string) ([]SSHKey, error) {
	return listKeys(ctx, s.st.ReadDB(), userID)
}

// listKeys returns the user's keys, oldest first.
func listKeys(ctx context.Context, q querier, userID string) ([]SSHKey, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+keyColumns+`
		FROM ssh_keys WHERE user_id = ? ORDER BY created_at, rowid`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	keys := []SSHKey{}
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

// DeleteKey removes one of the user's keys, or returns ErrNotFound, and
// ends the gateway connections it opened (OnKeyDeleted).
func (s *Service) DeleteKey(ctx context.Context, userID, id string) error {
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		k, err := scanKey(tx.QueryRowContext(ctx, `SELECT `+keyColumns+`
			FROM ssh_keys WHERE id = ? AND user_id = ?`, id, userID))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM ssh_keys WHERE id = ?`, id); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "ssh_key.delete", Target: audit.Target{Type: "ssh_key", ID: k.ID, Name: k.Name},
			Details: map[string]any{"fingerprint": k.Fingerprint, "type": k.Type, "user_id": userID}})
	})
	if err == nil {
		s.keyDeleted(userID, id)
	}
	return err
}

// UserByKey returns the user who registered the key with the SHA256
// fingerprint, and the key, for the gateway (§7.11.3), or ErrNotFound. A
// disabled user is returned too; the caller refuses them.
func (s *Service) UserByKey(ctx context.Context, fingerprint string) (User, SSHKey, error) {
	k, err := scanKey(s.st.ReadDB().QueryRowContext(ctx, `SELECT `+keyColumns+`
		FROM ssh_keys WHERE fingerprint = ?`, fingerprint))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, SSHKey{}, ErrNotFound
	}
	if err != nil {
		return User{}, SSHKey{}, err
	}
	u, err := getUser(ctx, s.st.ReadDB(), k.UserID)
	if err != nil {
		return User{}, SSHKey{}, err
	}
	return u, k, nil
}

// ProxySignInStale reports whether u is an account the auth proxy made
// that hasn't signed in through the proxy within
// auth.proxy.token_sign_in_window, so its keys don't open gateway
// connections, as its API tokens don't work (§7.26.3). A window of 0
// never expires.
func (s *Service) ProxySignInStale(u User) bool {
	w := s.cfg().Auth.Proxy.TokenSignInWindow.Std()
	return w > 0 && u.Source == SourceProxy && s.clock.Now().Sub(u.LastProxySignInAt) >= w
}
