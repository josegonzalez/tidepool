package config

import "time"

// Key rotation (PRD §8.7.4). Each rotatable key has a publish period,
// how long a new key is trusted before it may sign, and a retire delay,
// how long after the new key signs the old one may be retired. An admin
// takes each step; these only say when a step is allowed.

// The shortest retire delays: the longest anything the old key issued
// stays valid after it stops signing. Gateway certificates live an hour
// and are valid from a minute before they are signed (§7.11.3), agent
// certificates live 24 hours, backdated 5 minutes (§7.4.4), and
// identity tokens live 10 minutes, with a minute for clock skew
// (§7.19.3).
const (
	MinSSHCARetire = time.Hour + time.Minute
	MinTLSCARetire = 24*time.Hour + 5*time.Minute
	MinOIDCRetire  = 10*time.Minute + time.Minute
)

// MinOIDCPublish is the shortest OIDC publish period: secret stores
// cache the JWKS for an hour, and a minute covers clock skew, so a key
// that signs sooner may not be trusted yet.
const MinOIDCPublish = time.Hour + time.Minute

// Rotation holds the rotatable keys' periods.
type Rotation struct {
	SSHCA KeyRotation `yaml:"ssh_ca"`
	TLSCA KeyRotation `yaml:"tls_ca"`
	OIDC  KeyRotation `yaml:"oidc"`
}

// KeyRotation is one key's periods.
type KeyRotation struct {
	// Publish is how long a new key is published before it may sign.
	Publish Duration `yaml:"publish"`
	// RetireAfter is how long after the new key signs the old one may
	// be retired.
	RetireAfter Duration `yaml:"retire_after"`
}

// defaultRotation is keys.rotation when it isn't set.
func defaultRotation() Rotation {
	return Rotation{
		SSHCA: KeyRotation{Publish: Duration(time.Hour), RetireAfter: Duration(MinSSHCARetire)},
		TLSCA: KeyRotation{Publish: Duration(time.Hour), RetireAfter: Duration(MinTLSCARetire)},
		OIDC:  KeyRotation{Publish: Duration(2 * time.Hour), RetireAfter: Duration(MinOIDCRetire)},
	}
}

func (r Rotation) validate(ch *checker) {
	check := func(key string, k KeyRotation, minPublish, minRetire time.Duration) {
		if k.Publish.Std() < minPublish {
			ch.add("keys.rotation."+key+".publish", "must be at least %s", FormatDuration(minPublish))
		}
		if k.RetireAfter.Std() < minRetire {
			ch.add("keys.rotation."+key+".retire_after", "must be at least %s, so nothing the old key issued is still valid when it retires", FormatDuration(minRetire))
		}
	}
	check("ssh_ca", r.SSHCA, 0, MinSSHCARetire)
	check("tls_ca", r.TLSCA, 0, MinTLSCARetire)
	check("oidc", r.OIDC, MinOIDCPublish, MinOIDCRetire)
}
