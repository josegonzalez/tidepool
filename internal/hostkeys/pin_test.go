package hostkeys

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"database/sql"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/pki"
)

func hashed(name string) string {
	salt := []byte("0123456789abcdefghij")
	h := hmac.New(sha1.New, salt)
	_, _ = h.Write([]byte(name))
	return "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func TestParseHostKey(t *testing.T) {
	t.Parallel()
	k := edKey(t)
	weakKey, _ := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // G403: a key too short is what is tested
	weak, _ := ssh.NewPublicKey(&weakKey.PublicKey)
	type tc struct {
		in, address string
		port        int
		want        error
	}
	cases := []tc{
		{line(k), "web", 22, nil},
		{"  " + line(k) + " root@web\n", "web", 22, nil},
		{"WEB.example.com,10.0.0.1 " + line(k), "web.Example.com", 22, nil},
		{"web.example.com,10.0.0.1 " + line(k), "10.0.0.1", 22, nil},
		{"[web]:22 " + line(k), "web", 22, nil},
		{"[web]:2222 " + line(k), "web", 2222, nil},
		{"[2001:DB8::1]:2222 " + line(k), "2001:db8:0::1", 2222, nil},
		{"2001:db8:0::1 " + line(k), "2001:db8::1", 22, nil},
		{"*.example.com,!db.example.com " + line(k), "web.example.com", 22, nil},
		{"we?.example.* " + line(k), "web.example.com", 22, nil},
		{hashed("web") + " " + line(k), "web", 22, nil},
		{hashed("[web]:2222") + "\t" + line(k), "web", 2222, nil},

		{"web " + line(k), "db", 22, ErrOtherHost},
		{"web " + line(k), "web", 2222, ErrOtherHost},
		{"[web]:2222 " + line(k), "web", 22, ErrOtherHost},
		{"*.example.com,!db.example.com " + line(k), "db.example.com", 22, ErrOtherHost},
		{"we?? " + line(k), "web", 22, ErrOtherHost},
		{hashed("web") + " " + line(k), "db", 22, ErrOtherHost},
		{hashed("web") + " " + line(k), "web", 2222, ErrOtherHost},
		{"|1|x " + line(k), "web", 22, ErrOtherHost},
		{"|1|?|? " + line(k), "web", 22, ErrOtherHost},
		{"no-pty " + line(k), "web", 22, ErrOtherHost},
		{`command="a b" ` + line(k), "web", 22, ErrOtherHost},
		{`from="web" ` + line(k), "web", 22, ErrOtherHost},
		{"@revoked web " + line(k), "web", 22, ErrMarkedKey},
		{"@cert-authority web " + line(k), "web", 22, ErrMarkedKey},
		{line(weak), "web", 22, ErrWeakKey},
		{"web " + line(weak), "web", 22, ErrWeakKey},
		{line(rsaKey(t)), "web", 22, nil},
		{"ecdsa-sha2-nistp256 " + strings.Fields(line(k))[1], "web", 22, ErrBadKey},
		{"ssh-ed25519 AAAA", "web", 22, ErrBadKey},
		{"ssh-ed25519 ??", "web", 22, ErrBadKey},
		{"", "web", 22, ErrBadKey}, {"nonsense", "web", 22, ErrBadKey},
		{line(k) + "\n" + line(k), "web", 22, ErrBadKey},
		{strings.Repeat("a", maxPasted+1), "web", 22, ErrBadKey},
		{"ssh-dss AAAAB3NzaC1kc3MAAACBAP", "web", 22, ErrBadKey},
	}
	for _, c := range cases {
		got, err := ParseHostKey(c.in, c.address, c.port)
		if !errors.Is(err, c.want) || (c.want == nil && got == nil) {
			t.Errorf("ParseHostKey(%.60q, %q, %d) = %v, want %v", c.in, c.address, c.port, err, c.want)
		}
	}
	if got, err := ParseHostKey("web "+line(k), "web", 22); err != nil || Fingerprint(got) != Fingerprint(k) {
		t.Errorf("the key of a known_hosts line = %v", err)
	}
}

func TestPinTx(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := edKey(t)
	for range 2 {
		var fp string
		err := e.st.Tx(e.ctx, func(tx *sql.Tx) error {
			var err error
			fp, err = PinTx(e.ctx, tx, pki.KindHost, "h1", k, "u1", start)
			return err
		})
		if err != nil || fp != Fingerprint(k) {
			t.Fatalf("PinTx = %q, %v", fp, err)
		}
	}
	ks, err := e.svc.List(e.ctx, pki.KindHost, "h1")
	if err != nil || len(ks) != 1 || ks[0].Source != SourcePasted || ks[0].State != StatePinned || ks[0].DecidedBy != "u1" {
		t.Errorf("keys = %+v, %v", ks, err)
	}
}
