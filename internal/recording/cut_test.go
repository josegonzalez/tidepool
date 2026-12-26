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

// TestSCPTargetIsACopy: so is the path an scp command names, which is cut
// too.
func TestSCPTargetIsACopy(t *testing.T) {
	t.Parallel()
	command := "scp -t /srv/"
	p := newSCPParser(command)
	if p.target != "/srv/" || !p.dirTarget || unsafe.StringData(p.target) == unsafe.StringData(command[len("scp -t "):]) {
		t.Errorf("target = %q, or part of the command, folder %v", p.target, p.dirTarget)
	}
	p = newSCPParser("scp -t /" + strings.Repeat("x", maxCommand) + "/")
	if len(p.target) != maxCommand || !p.dirTarget {
		t.Errorf("a long target keeps %d bytes, folder %v", len(p.target), p.dirTarget)
	}
}
