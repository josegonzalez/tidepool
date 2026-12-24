package commands

import (
	"regexp"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// TestSnapshotsCLI takes, lists, restores and deletes snapshots, and
// deletes volumes. It sets the environment and swaps stdout, so it isn't
// parallel.
func TestSnapshotsCLI(t *testing.T) {
	f := &providertest.Fake{Name: "fake", Volumes: true, Snapshots: true}
	s := newServersAPIOn(t, f)
	s.useToken(t, "bob")
	ok(t, "create", "alpha", "--no-wait")
	s.RunAll()
	list, err := s.Service.List(s.Ctx, vms.Filter{OwnerID: vmstest.Bob, Name: "alpha"})
	if err != nil || len(list) != 1 {
		t.Fatalf("alpha: %v, %v", list, err)
	}
	alpha := list[0]
	out := ok(t, "volumes", "snapshot", "alpha")
	id := regexp.MustCompile(`snapshot ([a-z2-7]{26})`).FindStringSubmatch(out)
	if id == nil {
		t.Fatalf("snapshot = %q", out)
	}
	s.RunAll()
	if out := ok(t, "snapshots", "list"); !strings.Contains(out, id[1]) || !strings.Contains(out, "available") || !strings.Contains(out, "bob") {
		t.Errorf("snapshots list = %q", out)
	}
	if out := ok(t, "snapshots", "list", "--volume", "alpha", "--json"); !strings.Contains(out, `"state": "available"`) {
		t.Errorf("snapshots list --volume = %q", out)
	}
	if out := ok(t, "volumes", "snapshot", "alpha", "--json"); !strings.Contains(out, `"state": "creating"`) {
		t.Errorf("snapshot --json = %q", out)
	}
	s.RunAll()
	// Clone it into a new server.
	ok(t, "create", "beta", "--data-snapshot", id[1], "--no-wait")
	s.RunAll()

	// Restore needs either a name or --home.
	if out := fail(t, "snapshots", "restore", id[1]); !strings.Contains(out, "--name") {
		t.Errorf("restore without a target = %q", out)
	}
	if out := ok(t, "snapshots", "restore", id[1], "--name", "copy", "--size", "60G"); !strings.Contains(out, "60G") {
		t.Errorf("restore = %q", out)
	}
	if out := ok(t, "snapshots", "restore", id[1], "--name", "copy2", "--json"); !strings.Contains(out, `"state": "creating"`) {
		t.Errorf("restore --json = %q", out)
	}
	if out := fail(t, "snapshots", "restore", id[1], "--home"); !strings.Contains(out, "home") {
		t.Errorf("restore a taken home = %q", out)
	}
	s.RunAll()

	// Deleting asks first.
	if out := fail(t, "snapshots", "delete", id[1]); !strings.Contains(out, "--force") {
		t.Errorf("delete without --force = %q", out)
	}
	if out := ok(t, "snapshots", "delete", id[1], "--force"); !strings.Contains(out, "Deleting snapshot") {
		t.Errorf("delete = %q", out)
	}
	s.RunAll()

	// Deleting a volume asks for its name.
	if out := fail(t, "volumes", "destroy", "copy"); !strings.Contains(out, "--confirm=copy") {
		t.Errorf("volumes destroy without --confirm = %q", out)
	}
	if out := fail(t, "volumes", "destroy", "copy", "--confirm=nope"); !strings.Contains(out, "does not match") {
		t.Errorf("volumes destroy with a wrong --confirm = %q", out)
	}
	if out := ok(t, "volumes", "destroy", "copy", "--confirm=copy"); !strings.Contains(out, "Deleting volume") {
		t.Errorf("volumes destroy = %q", out)
	}
	if out := fail(t, "volumes", "destroy", "alpha", "--confirm=alpha"); !strings.Contains(out, "attached") {
		t.Errorf("delete an attached volume = %q", out)
	}
	if out := fail(t, "volumes", "destroy", "nope", "--confirm=nope"); !strings.Contains(out, `no volume "nope"`) {
		t.Errorf("delete a missing volume = %q", out)
	}
	s.RunAll()
	if out := ok(t, "volumes", "list"); strings.Contains(out, " copy ") {
		t.Errorf("deleted volume listed: %q", out)
	}
	if out := ok(t, "volumes", "list"); !strings.Contains(out, "copy2") {
		t.Errorf("restored volume not listed: %q", out)
	}
	_ = alpha
}
