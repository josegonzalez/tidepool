package bundle

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// SSH signatures, OpenSSH's PROTOCOL.sshsig: the format of
// `ssh-keygen -Y sign`, so a bundle's manifest verifies with
// `ssh-keygen -Y verify` as well as with Tidepool. The signed data
// starts with the magic "SSHSIG" and names its namespace, so a
// signature made for one purpose can't pass for another, nor for a
// signature of the SSH protocol itself.

const (
	sigMagic   = "SSHSIG"
	sigVersion = 1
	sigHash    = "sha512"
	armorBegin = "-----BEGIN SSH SIGNATURE-----"
	armorEnd   = "-----END SSH SIGNATURE-----"
	armorWidth = 70
)

// ErrSignature means a signature doesn't verify, or isn't one.
var ErrSignature = errors.New("bundle: the signature isn't valid")

// signedData is what an SSH signature signs over the message's hash.
func signedData(namespace, hashAlg string, hash []byte) []byte {
	return append([]byte(sigMagic), ssh.Marshal(struct {
		Namespace, Reserved, HashAlg string
		Hash                         []byte
	}{namespace, "", hashAlg, hash})...)
}

// envelope is an SSH signature's blob after the magic.
type envelope struct {
	Version   uint32
	PublicKey []byte
	Namespace string
	Reserved  string
	HashAlg   string
	Signature []byte
}

// SignSSH signs msg with the signer in namespace and returns the armored
// SSH signature. The signer must be an Ed25519 key, whose signature
// algorithm is its key type.
func SignSSH(signer ssh.Signer, namespace string, msg []byte) ([]byte, error) {
	if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return nil, fmt.Errorf("bundle: signing needs an Ed25519 key, not %s", signer.PublicKey().Type())
	}
	sum := sha512.Sum512(msg)
	sig, err := signer.Sign(rand.Reader, signedData(namespace, sigHash, sum[:]))
	if err != nil {
		return nil, fmt.Errorf("bundle: signing: %w", err)
	}
	blob := append([]byte(sigMagic), ssh.Marshal(envelope{Version: sigVersion, PublicKey: signer.PublicKey().Marshal(),
		Namespace: namespace, HashAlg: sigHash, Signature: ssh.Marshal(sig)})...)
	enc := base64.StdEncoding.EncodeToString(blob)
	var b strings.Builder
	b.WriteString(armorBegin + "\n")
	for len(enc) > armorWidth {
		b.WriteString(enc[:armorWidth] + "\n")
		enc = enc[armorWidth:]
	}
	b.WriteString(enc + "\n" + armorEnd + "\n")
	return []byte(b.String()), nil
}

// VerifySSH checks an armored SSH signature of msg in namespace and returns
// the key that made it. It doesn't say whether the key is trusted.
func VerifySSH(armored []byte, namespace string, msg []byte) (ssh.PublicKey, error) {
	text := strings.TrimSpace(string(armored))
	if !strings.HasPrefix(text, armorBegin) || !strings.HasSuffix(text, armorEnd) {
		return nil, fmt.Errorf("%w: it isn't an armored SSH signature", ErrSignature)
	}
	text = strings.Join(strings.Fields(text[len(armorBegin):len(text)-len(armorEnd)]), "")
	blob, err := base64.StdEncoding.DecodeString(text)
	if err != nil || !bytes.HasPrefix(blob, []byte(sigMagic)) {
		return nil, fmt.Errorf("%w: it isn't an SSH signature", ErrSignature)
	}
	var env envelope
	if err := ssh.Unmarshal(blob[len(sigMagic):], &env); err != nil || env.Version != sigVersion {
		return nil, fmt.Errorf("%w: it isn't a version %d SSH signature", ErrSignature, sigVersion)
	}
	if env.Namespace != namespace {
		return nil, fmt.Errorf("%w: it was made for %q, not %q", ErrSignature, env.Namespace, namespace)
	}
	pub, err := ssh.ParsePublicKey(env.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: its key can't be read", ErrSignature)
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(env.Signature, &sig); err != nil {
		return nil, fmt.Errorf("%w: its signature can't be read", ErrSignature)
	}
	var hash []byte
	switch env.HashAlg {
	case "sha512":
		s := sha512.Sum512(msg)
		hash = s[:]
	default:
		return nil, fmt.Errorf("%w: it uses the hash %q, not sha512", ErrSignature, env.HashAlg)
	}
	if err := pub.Verify(signedData(namespace, env.HashAlg, hash), &sig); err != nil {
		return nil, fmt.Errorf("%w: it doesn't match the signed file", ErrSignature)
	}
	return pub, nil
}
