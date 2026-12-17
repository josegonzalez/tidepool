// Package logtest captures log output in tests and lets a test wait for a
// line to appear without sleeping.
package logtest

import (
	"context"
	"strings"
	"sync"
)

// Buffer is an io.Writer that keeps what is written to it. It is safe for
// concurrent use.
type Buffer struct {
	mu      sync.Mutex
	b       strings.Builder
	changed chan struct{}
}

// signal returns the channel the next Write closes. The caller holds mu.
func (b *Buffer) signal() chan struct{} {
	if b.changed == nil {
		b.changed = make(chan struct{})
	}
	return b.changed
}

// Write appends p and wakes WaitFor callers.
func (b *Buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.b.Write(p)
	close(b.signal())
	b.changed = nil
	return len(p), nil
}

// String returns everything written so far.
func (b *Buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// WaitFor waits until what was written contains substr, and returns ctx's
// error if ctx ends first.
func (b *Buffer) WaitFor(ctx context.Context, substr string) error {
	for {
		b.mu.Lock()
		found := strings.Contains(b.b.String(), substr)
		changed := b.signal()
		b.mu.Unlock()
		if found {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
