package logtest

import (
	"context"
	"errors"
	"testing"
)

func TestBuffer(t *testing.T) {
	t.Parallel()
	var b Buffer
	if _, err := b.Write([]byte("first\n")); err != nil {
		t.Fatal(err)
	}
	if err := b.WaitFor(t.Context(), "first"); err != nil {
		t.Fatalf("WaitFor a line already written: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- b.WaitFor(t.Context(), "second") }()
	_, _ = b.Write([]byte("other\n"))
	_, _ = b.Write([]byte("second\n"))
	if err := <-done; err != nil {
		t.Fatalf("WaitFor a later line: %v", err)
	}
	if got, want := b.String(), "first\nother\nsecond\n"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := b.WaitFor(ctx, "never"); !errors.Is(err, context.Canceled) {
		t.Errorf("WaitFor with an ended context = %v, want context.Canceled", err)
	}
}
