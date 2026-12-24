package commands

import (
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// TestVolumesCLI creates servers with volumes and changes them. It sets
// the environment and swaps stdout, so it isn't parallel.
func TestVolumesCLI(t *testing.T) {
	f := &providertest.Fake{Name: "fake", Volumes: true}
	s := newServersAPIOn(t, f)
	s.useToken(t, "bob")
	f.SetVolumeMonthlyCents(400)
	if out := ok(t, "volumes", "list"); strings.Contains(out, "data") {
		t.Errorf("volumes list without volumes = %q", out)
	}
	ok(t, "create", "alpha", "--data-size", "80G", "--no-wait")
	ok(t, "create", "beta", "--no-wait")
	s.RunAll()
	out := ok(t, "volumes", "list")
	for _, want := range []string{"home", "alpha", "80G", "attached", "$4.00/mo", "beta", "50G"} {
		if !strings.Contains(out, want) {
			t.Errorf("volumes list lacks %q: %q", want, out)
		}
	}
	if out := ok(t, "volumes", "list", "--json"); !strings.Contains(out, `"size": "80G"`) {
		t.Errorf("volumes list --json = %q", out)
	}
	ids := map[string]string{}
	for _, name := range []string{"alpha", "beta"} {
		v, err := s.Service.List(s.Ctx, vms.Filter{OwnerID: vmstest.Bob, Name: name})
		if err != nil || len(v) != 1 {
			t.Fatalf("%s: %v, %v", name, v, err)
		}
		ids[name] = v[0].ID
		if err := s.Bootstrap(v[0].ID); err != nil {
			t.Fatal(err)
		}
		ok(t, "stop", name)
		s.RunAll()
	}
	if out := ok(t, "volumes", "grow", "alpha", "100G"); !strings.Contains(out, "Grew volume") || !strings.Contains(out, "100G") {
		t.Errorf("grow = %q", out)
	}
	ok(t, "volumes", "release", "beta")
	if out := ok(t, "volumes", "release", "alpha", "--json"); !strings.Contains(out, `"state": "available"`) {
		t.Errorf("release --json = %q", out)
	}
	if out := ok(t, "volumes", "attach", "alpha", "beta"); !strings.Contains(out, "Attached volume") {
		t.Errorf("attach = %q", out)
	}
	// A lost volume of the same name doesn't make the name ambiguous.
	if _, err := s.Store.DB().Exec(`INSERT INTO volumes (id, kind, owner_id, vm_name, provider_id, region, size_bytes, state,
		error, create_called_at, created_at, updated_at) SELECT 'lostvol', kind, owner_id, vm_name, provider_id, region, size_bytes,
		'lost', 'gone', created_at, created_at, updated_at FROM volumes WHERE kind = 'data' AND vm_name = 'alpha'`); err != nil {
		t.Fatal(err)
	}
	if out := ok(t, "volumes", "grow", "alpha", "110G"); !strings.Contains(out, "110G") {
		t.Errorf("grow beside a lost volume = %q", out)
	}
	if out := fail(t, "volumes", "release", "nope"); !strings.Contains(out, `no volume "nope"`) {
		t.Errorf("release of a missing volume = %q", out)
	}
	if out := fail(t, "volumes", "grow", "alpha", "1G"); !strings.Contains(out, "larger") {
		t.Errorf("shrink = %q", out)
	}
	// The same name in two regions is ambiguous.
	if _, _, err := s.Service.Terminate(s.Ctx, ids["alpha"]); err != nil {
		t.Fatal(err)
	}
	s.RunAll()
	if r := runCLI(t, "create", "alpha", "--region", "remote", "--no-wait"); r.code != 0 {
		t.Fatalf("create = %q %q", r.stdout, r.stderr)
	}
	s.RunAll()
	if out := fail(t, "volumes", "release", "alpha"); !strings.Contains(out, "several") {
		t.Errorf("ambiguous = %q", out)
	}
}
