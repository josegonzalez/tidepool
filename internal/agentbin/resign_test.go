package agentbin

import "testing"

// TestResign signs the binaries again with a rotated TLS CA's key
// (§8.7.4); a failure keeps the signatures they had.
func TestResign(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeBin(t, dir, "amd64", "amd64 binary")
	old, next := newKey(t), newKey(t)
	s, err := Load(Options{Dir: dir, Version: "1", Signer: old})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Resign(badSigner{next}); err == nil {
		t.Fatal("Resign with a failing signer succeeded")
	}
	b, _ := s.Get("amd64")
	if !Verify(&old.PublicKey, "amd64", "1", b.SHA256, b.Signature) {
		t.Fatal("a failed Resign changed the signature")
	}
	if err := s.Resign(next); err != nil {
		t.Fatal(err)
	}
	b, _ = s.Get("amd64")
	if !Verify(&next.PublicKey, "amd64", "1", b.SHA256, b.Signature) || Verify(&old.PublicKey, "amd64", "1", b.SHA256, b.Signature) {
		t.Error("the binary isn't signed by the new key alone")
	}
}
