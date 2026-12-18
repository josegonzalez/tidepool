package commands

import (
	"crypto"
	"sync"
)

// signerWatch remembers the key that last signed the agent binaries, so
// a rotation re-signs them only when that key changes (§8.7.4).
type signerWatch struct {
	mu   sync.Mutex
	last crypto.Signer
}

func newSignerWatch(s crypto.Signer) *signerWatch { return &signerWatch{last: s} }

// swap records s, and reports whether its public key differs from the
// last one's.
func (w *signerWatch) swap(s crypto.Signer) (crypto.Signer, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	type equaler interface{ Equal(crypto.PublicKey) bool }
	if pub, ok := s.Public().(equaler); ok && pub.Equal(w.last.Public()) {
		return s, false
	}
	w.last = s
	return s, true
}
