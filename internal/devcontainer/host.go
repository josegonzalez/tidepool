package devcontainer

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// PrincipalsDir holds the principal each account logs in with through
// the gateway, a file named by its login (sshd's AuthorizedPrincipalsFile).
const PrincipalsDir = "/etc/ssh/tidepool_principals"

// HostState is what a session's login says of the server itself.
type HostState int

// Host states.
const (
	// HostNone: the login didn't ask for the server itself.
	HostNone HostState = iota
	// HostYes: a gateway hop to the server itself (HostExtension).
	HostYes
	// HostExpired: a hop to the server itself whose certificate has
	// expired since, as for a new session on a connection open longer
	// than it lasts; it goes neither to the container nor the server.
	HostExpired
)

// HostCheck is what HostMark reads.
type HostCheck struct {
	// AuthFile is the file sshd wrote the login's methods to
	// (SSH_USER_AUTH).
	AuthFile string
	// CAFile holds the keys of Tidepool's SSH CA, one per line
	// (UserCAFile).
	CAFile string
	// PrincipalsFile holds the principals the account logs in with
	// (PrincipalsDir/<login>).
	PrincipalsFile string
	// Connection is the session's SSH_CONNECTION, whose client address
	// the certificate's source-address must allow.
	Connection string
	Now        time.Time
}

// HostMark reports whether the session's login presented a user
// certificate Tidepool's SSH CA signed, for one of the account's
// principals, from an address its source-address allows, with
// HostExtension: the gateway's mark of a connection to the server
// itself. Anything else, a forged certificate or a missing or
// unreadable file among them, is HostNone; such a certificate past its
// validity is HostExpired.
func HostMark(c HostCheck) HostState {
	if c.AuthFile == "" {
		return HostNone
	}
	auth, err1 := readSmall(c.AuthFile)
	caData, err2 := readSmall(c.CAFile)
	principals, err3 := readSmall(c.PrincipalsFile)
	if errors.Join(err1, err2, err3) != nil {
		return HostNone
	}
	cas := authorizedKeys(caData)
	if len(cas) == 0 {
		return HostNone
	}
	mine := strings.Fields(string(principals))
	client, _, _ := strings.Cut(c.Connection, " ")
	state := HostNone
	for line := range strings.Lines(string(auth)) {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "publickey ")
		if !ok {
			continue
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rest))
		if err != nil {
			continue
		}
		cert, ok := pub.(*ssh.Certificate)
		if !ok || cert.CertType != ssh.UserCert {
			continue
		}
		if _, has := cert.Extensions[HostExtension]; !has {
			continue
		}
		switch checkHost(cert, cas, mine, client, c.Now) {
		case HostYes:
			return HostYes
		case HostExpired:
			state = HostExpired
		}
	}
	return state
}

// checkHost checks one marked certificate.
func checkHost(cert *ssh.Certificate, cas []ssh.PublicKey, principals []string, client string, now time.Time) HostState {
	if !slices.ContainsFunc(cas, func(ca ssh.PublicKey) bool { return bytes.Equal(ca.Marshal(), cert.SignatureKey.Marshal()) }) {
		return HostNone
	}
	principal := ""
	for _, p := range cert.ValidPrincipals {
		if slices.Contains(principals, p) {
			principal = p
			break
		}
	}
	if principal == "" || !sourceAllowed(cert.CriticalOptions["source-address"], client) {
		return HostNone
	}
	// CheckCert checks the signature and the options at a time the
	// certificate is valid; its validity is checked against now after.
	at := time.Unix(int64(cert.ValidAfter), 0) // #nosec G115 -- a certificate's time fits.
	checker := &ssh.CertChecker{Clock: func() time.Time { return at }, SupportedCriticalOptions: []string{"source-address"}}
	if checker.CheckCert(principal, cert) != nil {
		return HostNone
	}
	unix := now.Unix()
	if unix < 0 || uint64(unix) < cert.ValidAfter || (cert.ValidBefore != ssh.CertTimeInfinity && uint64(unix) >= cert.ValidBefore) {
		return HostExpired
	}
	return HostYes
}

// sourceAllowed reports whether a certificate's source-address, a comma
// separated list of addresses and CIDR blocks, allows the client's
// address; a certificate without one allows any.
func sourceAllowed(list, client string) bool {
	if list == "" {
		return true
	}
	ip := net.ParseIP(client)
	if ip == nil {
		return false
	}
	for _, a := range strings.Split(list, ",") {
		a = strings.TrimSpace(a)
		if _, block, err := net.ParseCIDR(a); err == nil {
			if block.Contains(ip) {
				return true
			}
		} else if other := net.ParseIP(a); other != nil && other.Equal(ip) {
			return true
		}
	}
	return false
}

// authorizedKeys are the keys of an authorized_keys file, certificates
// left out.
func authorizedKeys(data []byte) []ssh.PublicKey {
	var keys []ssh.PublicKey
	for rest := data; len(rest) > 0; {
		k, _, _, r, err := ssh.ParseAuthorizedKey(rest)
		if err != nil {
			break
		}
		if _, isCert := k.(*ssh.Certificate); !isCert {
			keys = append(keys, k)
		}
		rest = r
	}
	return keys
}

// PrincipalsFile is the principals file of the login in dir
// (PrincipalsDir when empty).
func PrincipalsFile(dir, login string) string {
	if dir == "" {
		dir = PrincipalsDir
	}
	return filepath.Join(dir, login)
}

// readSmall reads a file of at most 64 KiB.
func readSmall(file string) ([]byte, error) {
	f, err := os.Open(file) //nolint:gosec // G304: sshd's and the agent's files
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 64<<10+1))
	if err != nil {
		return nil, err
	}
	if len(b) > 64<<10 {
		return nil, errors.New("devcontainer: the file is too large")
	}
	return b, nil
}
