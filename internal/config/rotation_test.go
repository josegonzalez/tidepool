package config

import (
	"testing"
	"time"
)

func TestRotationValidation(t *testing.T) {
	t.Parallel()
	c := validDefault()
	c.Keys.Rotation = Rotation{
		SSHCA: KeyRotation{Publish: 0, RetireAfter: Duration(time.Hour)},
		TLSCA: KeyRotation{Publish: Duration(time.Minute), RetireAfter: Duration(24 * time.Hour)},
		OIDC:  KeyRotation{Publish: Duration(30 * time.Minute), RetireAfter: Duration(10 * time.Minute)},
	}
	checkProblems(t, problems(t, c), []string{
		"keys.rotation.ssh_ca.retire_after: must be at least 61m, so nothing the old key issued is still valid when it retires",
		"keys.rotation.tls_ca.retire_after: must be at least 1445m, so nothing the old key issued is still valid when it retires",
		"keys.rotation.oidc.publish: must be at least 61m",
		"keys.rotation.oidc.retire_after: must be at least 11m, so nothing the old key issued is still valid when it retires",
	})
	// The minimums are allowed, and longer periods.
	c.Keys.Rotation = Rotation{
		SSHCA: KeyRotation{RetireAfter: Duration(MinSSHCARetire)},
		TLSCA: KeyRotation{RetireAfter: Duration(MinTLSCARetire)},
		OIDC:  KeyRotation{Publish: Duration(MinOIDCPublish), RetireAfter: Duration(7 * Day)},
	}
	checkProblems(t, problems(t, c), nil)
}
