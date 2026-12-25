package devcontainer

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// ca is a CA key and its authorized_keys line.
func ca(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, string(ssh.MarshalAuthorizedKey(s.PublicKey()))
}

// certOpts are a test certificate's fields.
type certOpts struct {
	ext, crit  map[string]string
	principals []string
	after      time.Time
	before     time.Time
}

// cert is a user certificate the signer signed, with ext, for the
// principal ada logs in with, valid around now, with the source-address
// the gateway's hop certificates hold.
func cert(t *testing.T, signer ssh.Signer, ext map[string]string, now time.Time) string {
	t.Helper()
	return certWith(t, signer, certOpts{ext: ext, crit: map[string]string{"source-address": "127.0.0.1/32,::1/128"},
		after: now.Add(-time.Minute), before: now.Add(time.Hour)})
}

func certWith(t *testing.T, signer ssh.Signer, o certOpts) string {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewSignerFromSigner(priv)
	if o.principals == nil {
		o.principals = []string{"tidepool:vm:ada"}
	}
	before := uint64(ssh.CertTimeInfinity)
	if !o.before.IsZero() {
		before = uint64(o.before.Unix()) // #nosec G115 -- a time fits.
	}
	c := &ssh.Certificate{Key: k.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: o.principals,
		ValidAfter: uint64(o.after.Unix()), ValidBefore: before, // #nosec G115 -- a time fits.
		Permissions: ssh.Permissions{Extensions: o.ext, CriticalOptions: o.crit}}
	if err := c.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c)))
}

func mustCA(t *testing.T) ssh.Signer {
	t.Helper()
	s, _ := ca(t)
	return s
}

func TestHostMark(t *testing.T) {
	t.Parallel()
	now := time.Now()
	dir := t.TempDir()
	signer, line := ca(t)
	other, otherLine := ca(t)
	caFile := filepath.Join(dir, "ca.pub")
	_ = os.WriteFile(caFile, []byte(otherLine+line), 0o644)
	principals := filepath.Join(dir, "ada")
	_ = os.WriteFile(principals, []byte("tidepool:vm:ada\n"), 0o644)
	host := map[string]string{"permit-pty": "", HostExtension: ""}
	src := map[string]string{"source-address": "127.0.0.1/32,::1/128"}
	write := func(content string) string {
		f := filepath.Join(t.TempDir(), "auth")
		_ = os.WriteFile(f, []byte(content), 0o600)
		return f
	}
	check := func(auth string) HostCheck {
		return HostCheck{AuthFile: write(auth), CAFile: caFile, PrincipalsFile: principals, Connection: "127.0.0.1 50000 127.0.0.1 22", Now: now}
	}
	plainKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	valid := func(o certOpts) certOpts { o.after, o.before = now.Add(-time.Minute), now.Add(time.Hour); return o }
	for name, c := range map[string]struct {
		auth string
		want HostState
	}{
		"host":              {"publickey " + cert(t, signer, host, now) + "\n", HostYes},
		"second CA key":     {"publickey " + cert(t, other, host, now) + "\n", HostYes},
		"after another key": {"password\npublickey " + plainKey + "\npublickey " + cert(t, signer, host, now) + "\n", HostYes},
		"no options":        {"publickey " + certWith(t, signer, valid(certOpts{ext: host})) + "\n", HostYes},
		"forever":           {"publickey " + certWith(t, signer, certOpts{ext: host, after: now.Add(-time.Minute)}) + "\n", HostYes},
		"no extension":      {"publickey " + cert(t, signer, map[string]string{"permit-pty": ""}, now) + "\n", HostNone},
		"forged":            {"publickey " + cert(t, mustCA(t), host, now) + "\n", HostNone},
		"expired":           {"publickey " + cert(t, signer, host, now.Add(-2*time.Hour)) + "\n", HostExpired},
		"not yet":           {"publickey " + cert(t, signer, host, now.Add(2*time.Hour)) + "\n", HostExpired},
		"forged, expired":   {"publickey " + cert(t, mustCA(t), host, now.Add(-2*time.Hour)) + "\n", HostNone},
		"plain key":         {"publickey " + plainKey + "\n", HostNone},
		"junk":              {"publickey nope\n", HostNone},
		"unknown option":    {"publickey " + certWith(t, signer, valid(certOpts{ext: host, crit: map[string]string{"force-command": "true"}})) + "\n", HostNone},
		"another principal": {"publickey " + certWith(t, signer, valid(certOpts{ext: host, crit: src, principals: []string{"tidepool:vm:bob"}})) + "\n", HostNone},
		"another address":   {"publickey " + certWith(t, signer, valid(certOpts{ext: host, crit: map[string]string{"source-address": "10.0.0.0/8,192.168.1.1"}})) + "\n", HostNone},
		"an address":        {"publickey " + certWith(t, signer, valid(certOpts{ext: host, crit: map[string]string{"source-address": "10.0.0.1, 127.0.0.1"}})) + "\n", HostYes},
		"expired then valid": {"publickey " + cert(t, signer, host, now.Add(-2*time.Hour)) + "\npublickey " + cert(t, signer, host, now) + "\n",
			HostYes},
	} {
		if got := HostMark(check(c.auth)); got != c.want {
			t.Errorf("%s = %v", name, got)
		}
	}
	good := check("publickey " + cert(t, signer, host, now) + "\n")
	for name, c := range map[string]func(HostCheck) HostCheck{
		"no auth file":       func(c HostCheck) HostCheck { c.AuthFile = ""; return c },
		"missing auth file":  func(c HostCheck) HostCheck { c.AuthFile = filepath.Join(dir, "none"); return c },
		"no CA":              func(c HostCheck) HostCheck { c.CAFile = filepath.Join(dir, "none"); return c },
		"junk CA":            func(c HostCheck) HostCheck { c.CAFile = write("junk"); return c },
		"a cert as CA":       func(c HostCheck) HostCheck { c.CAFile = write(cert(t, signer, host, now) + "\n"); return c },
		"no principals":      func(c HostCheck) HostCheck { c.PrincipalsFile = filepath.Join(dir, "none"); return c },
		"huge":               func(c HostCheck) HostCheck { c.AuthFile = write(strings.Repeat("x", 65<<10)); return c },
		"no connection":      func(c HostCheck) HostCheck { c.Connection = ""; return c },
		"another connection": func(c HostCheck) HostCheck { c.Connection = "10.0.0.9 1 10.0.0.1 22"; return c },
		"before 1970":        func(c HostCheck) HostCheck { c.Now = time.Unix(-5, 0); return c },
	} {
		want := HostNone
		if name == "before 1970" {
			want = HostExpired
		}
		if got := HostMark(c(good)); got != want {
			t.Errorf("%s = %v", name, got)
		}
	}
	if HostMark(good) != HostYes {
		t.Error("the good check")
	}
	if PrincipalsFile("", "ada") != filepath.Join(PrincipalsDir, "ada") || PrincipalsFile("/p", "ada") != "/p/ada" {
		t.Error("principals file")
	}
}
