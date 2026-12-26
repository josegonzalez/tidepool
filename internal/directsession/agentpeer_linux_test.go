package directsession

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPeerInCgroups: a connection is told by the control groups of the
// process that made it, which is this one.
func TestPeerInCgroups(t *testing.T) {
	t.Parallel()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(shortDir(t), "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	made, err := net.Dial("unix", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = made.Close() }()
	c, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	b, err := readCgroup(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	own := strings.Split(strings.TrimSpace(string(b)), "\n")
	if !peerInCgroups(c, own) {
		t.Errorf("not in its own groups %q", own)
	}
	if peerInCgroups(c, []string{containerGroup}) || peerInCgroups(c, nil) {
		t.Error("in a container's groups")
	}
	_ = c.Close()
	if peerInCgroups(c, own) {
		t.Error("a closed connection is in the groups")
	}
	if _, err := readCgroup(1 << 30); err == nil {
		t.Error("read the groups of no process")
	}
}
