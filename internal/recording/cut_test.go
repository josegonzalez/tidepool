package recording

import (
	"strings"
	"testing"
	"unsafe"
)

// TestCutCopies: what is kept of a long command doesn't hold on to it.
func TestCutCopies(t *testing.T) {
	t.Parallel()
	s := strings.Repeat("x", 100)
	if c := cut(s, 10); c != s[:10] || unsafe.StringData(c) == unsafe.StringData(s) {
		t.Errorf("cut = %q, or part of the original", c)
	}
}
