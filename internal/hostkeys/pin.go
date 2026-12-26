package hostkeys

import (
	"context"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // G505: known_hosts hashes names with HMAC-SHA1
	"database/sql"
	"encoding/base64"
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/pki"
)

// maxPasted bounds a pasted line, which a known_hosts line with a long
// RSA key stays well within.
const maxPasted = 16 << 10

// minRSABits is the least size of an RSA key an admin can pin.
const minRSABits = 2048

// Why a pasted key is refused; each text ends a sentence about the key.
var (
	// ErrBadKey means a pasted host key isn't a public key or known_hosts
	// line of a type Tidepool pins.
	ErrBadKey = errors.New("hostkeys: must be an ed25519, ECDSA or RSA public key, or a known_hosts line for one")
	// ErrMarkedKey means a known_hosts line says the key is revoked or a
	// certificate authority's, which isn't the host's own key.
	ErrMarkedKey = errors.New("hostkeys: must be the host's own key, not a line marked @revoked or @cert-authority")
	// ErrWeakKey means an RSA key shorter than minRSABits.
	ErrWeakKey = errors.New("hostkeys: must have at least 2048 bits if it is an RSA key")
	// ErrOtherHost means a known_hosts line isn't for the host, or is an
	// authorized_keys line with options.
	ErrOtherHost = errors.New("hostkeys: must be a public key without options, or a known_hosts line for the host's address and port")
)

// ParseHostKey parses the SSH host key of the host at address and port,
// pasted as an OpenSSH public key line, such as the host's
// /etc/ssh/ssh_host_ed25519_key.pub, or as a known_hosts line for it.
func ParseHostKey(s, address string, port int) (ssh.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxPasted || strings.ContainsAny(s, "\r\n") {
		return nil, ErrBadKey
	}
	if s[0] == '@' {
		return nil, ErrMarkedKey
	}
	fields := strings.Fields(s)
	// A public key line starts with the key's type; anything else first
	// is a known_hosts line's hosts or an authorized_keys line's options,
	// which name no host.
	hosts := ""
	if !Supported(fields[0]) {
		hosts, fields = fields[0], fields[1:]
	}
	if len(fields) < 2 {
		return nil, ErrBadKey
	}
	raw, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		if hosts != "" {
			return nil, ErrOtherHost
		}
		return nil, ErrBadKey
	}
	key, err := ssh.ParsePublicKey(raw)
	if err != nil || key.Type() != fields[0] || !Supported(fields[0]) {
		return nil, ErrBadKey
	}
	if ck, ok := key.(ssh.CryptoPublicKey); ok {
		if r, ok := ck.CryptoPublicKey().(*rsa.PublicKey); ok && r.N.BitLen() < minRSABits {
			return nil, ErrWeakKey
		}
	}
	if hosts != "" && !knownHostMatches(hosts, address, port) {
		return nil, ErrOtherHost
	}
	return key, nil
}

// knownHost is how known_hosts names a host: the address alone for port
// 22, and [address]:port for another.
func knownHost(address string, port int) string {
	address = strings.ToLower(address)
	if ip, err := netip.ParseAddr(address); err == nil {
		address = ip.String()
	}
	if port == 22 {
		return address
	}
	return "[" + address + "]:" + strconv.Itoa(port)
}

// knownHostMatches reports whether a known_hosts line's host field is for
// the address and port, as OpenSSH reads it: patterns separated by
// commas, with * and ?, where one with ! that matches wins, or one hashed
// name.
func knownHostMatches(field, address string, port int) bool {
	name := knownHost(address, port)
	if strings.HasPrefix(field, "|") {
		return hashedHostMatches(field, name)
	}
	matched := false
	for p := range strings.SplitSeq(strings.ToLower(field), ",") {
		p, not := strings.CutPrefix(p, "!")
		// [name]:22 is another spelling of name.
		if host, ok := strings.CutSuffix(p, "]:22"); ok {
			p = strings.TrimPrefix(host, "[")
		}
		if ip, err := netip.ParseAddr(p); err == nil {
			p = ip.String()
		}
		if !wildcard(p, name) {
			continue
		}
		if not {
			return false
		}
		matched = true
	}
	return matched
}

// hashedHostMatches checks a |1|salt|hash name: the HMAC-SHA1 of the
// host's name keyed by the salt.
func hashedHostMatches(field, name string) bool {
	parts := strings.Split(field, "|")
	if len(parts) != 4 || parts[1] != "1" {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(parts[2])
	want, err2 := base64.StdEncoding.DecodeString(parts[3])
	if err != nil || err2 != nil {
		return false
	}
	h := hmac.New(sha1.New, salt)
	_, _ = h.Write([]byte(name))
	return hmac.Equal(h.Sum(nil), want)
}

// wildcard reports whether s matches a pattern of literal characters, *
// for any run and ? for any one.
func wildcard(pattern, s string) bool {
	star, next := -1, 0
	i, j := 0, 0
	for j < len(s) {
		switch {
		case i < len(pattern) && pattern[i] == '*':
			star, next = i, j
			i++
		case i < len(pattern) && (pattern[i] == '?' || pattern[i] == s[j]):
			i++
			j++
		case star >= 0:
			next++
			i, j = star+1, next
		default:
			return false
		}
	}
	return strings.Trim(pattern[i:], "*") == ""
}

// PinTx pins key for an agentless host inside tx, as an admin pasted it,
// and returns its fingerprint: beside the keys pinned already, as for
// another type or ahead of a change on the host, or in their place with
// replace. by is the admin's user id. A host whose agent reported the key
// as its own loses it (contest), whoever enrolled it: the admin says whose
// key it is. When other machines have the key, confirm must be the
// SharedError's Sharing, which PinTx answers otherwise. It returns what is
// known of the key at them.
func (s *Service) PinTx(ctx context.Context, tx *sql.Tx, id string, key ssh.PublicKey, by string, replace bool, confirm string) (string, []Known, error) {
	fp := Fingerprint(key)
	now := s.clock.Now().UTC()
	target := pki.Identity{Kind: pki.KindHost, ID: id}
	m, _, err := live(ctx, tx, target)
	if err != nil {
		return "", nil, err
	}
	also, err := known(ctx, tx, pki.KindHost, id, []string{fp})
	if err != nil {
		return "", nil, err
	}
	if code := sharing(also); code != confirm {
		return "", nil, &SharedError{Known: also, Sharing: code}
	}
	if replace {
		if _, err := tx.ExecContext(ctx, `UPDATE host_keys SET state = ?, decided_by = ?, decided_at = ? WHERE target_kind = ?
			AND target_id = ? AND state = ? AND fingerprint <> ?`, StateRetired, by, now, pki.KindHost, id, StatePinned, fp); err != nil {
			return "", nil, err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO host_keys (id, target_kind, target_id, algorithm, public_key, fingerprint,
		source, state, seen_at, decided_by, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (target_kind, target_id, fingerprint) DO UPDATE SET source = excluded.source, state = excluded.state,
		decided_by = excluded.decided_by, decided_at = excluded.decided_at, dismissed = 0, contested = 0`,
		newID(), pki.KindHost, id, key.Type(), authorized(key), fp, SourcePasted, StatePinned, now, by, now); err != nil {
		return "", nil, err
	}
	if err := relabel(ctx, tx, pki.KindHost, id); err != nil {
		return "", nil, err
	}
	if err := pruneRetired(ctx, tx, pki.KindHost, id); err != nil {
		return "", nil, err
	}
	if err := s.contest(ctx, tx, m, also, now); err != nil {
		return "", nil, err
	}
	s.changed(tx, target)
	return fp, also, nil
}
