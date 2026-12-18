package commands

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
)

func TestSignerWatch(t *testing.T) {
	t.Parallel()
	a, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	w := newSignerWatch(a)
	if _, changed := w.swap(a); changed {
		t.Error("the same key changed")
	}
	if s, changed := w.swap(b); !changed || s != b {
		t.Error("a new key didn't change")
	}
	if _, changed := w.swap(b); changed {
		t.Error("the new key changed again")
	}
}
