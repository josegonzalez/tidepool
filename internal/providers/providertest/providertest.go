package providertest

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers"
)

// tb is the part of *testing.T the suite's checks use, so its own tests
// can see them fail.
type tb interface {
	Helper()
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
	Fatal(args ...any)
}

// Factory returns a fresh provider, with no instances, for one subtest.
type Factory func(t *testing.T) providers.Provider

// Run is the conformance suite for providers (PRD §7.3): a provider
// that passes it can be used by the Service. It drives an instance
// through create, status, stop, start, list and destroy, handing each
// call the state blob the last one returned as the Service does,
// checks every other mode answers a valid result or ErrUnsupported, and
// that a cancelled call is reported as cancelled. Every result must pass
// providers.CheckResult.
func Run(t *testing.T, newProvider Factory) {
	t.Run("lifecycle", func(t *testing.T) { lifecycle(t, newProvider(t)) })
	t.Run("other modes", func(t *testing.T) { otherModes(t, newProvider(t)) })
	t.Run("cancelled", func(t *testing.T) { cancelled(t, newProvider(t)) })
}

// Labels are the labels the suite puts on its instances.
var Labels = map[string]string{"tidepool.installation": "conformance", "tidepool.vm": "vm-1"}

// caller threads one resource's state blob between calls, as the
// Service does.
type caller struct {
	t     tb
	p     providers.Provider
	state json.RawMessage
}

func (c *caller) call(req providers.Request) (providers.Response, error) {
	c.t.Helper()
	req.Version, req.Provider, req.State = providers.ContractVersion, "conformance", c.state
	resp, err := c.p.Call(context.Background(), req)
	if err != nil {
		return resp, err
	}
	if err := providers.CheckResult(req.Mode, resp); err != nil {
		c.t.Fatalf("%s: %v", req.Mode, err)
	}
	if resp.State.Set {
		c.state = resp.State.Value
	}
	return resp, nil
}

func (c *caller) must(req providers.Request) providers.Response {
	c.t.Helper()
	resp, err := c.call(req)
	if err != nil {
		c.t.Fatalf("%s: %v", req.Mode, err)
	}
	return resp
}

func (c *caller) status(id, want string) {
	c.t.Helper()
	var st providers.StatusResult
	if err := c.must(providers.Request{Mode: providers.ModeStatus, InstanceID: id}).Decode(&st); err != nil {
		c.t.Fatal(err)
	}
	if st.State != want {
		c.t.Fatalf("status = %q, want %q", st.State, want)
	}
}

func lifecycle(t tb, p providers.Provider) {
	c := &caller{t: t, p: p}
	var created providers.CreateResult
	err := c.must(providers.Request{
		Mode:     providers.ModeCreate,
		Template: &providers.Template{ID: "tpl", Version: 1, Image: "image-1", Size: "small", Arch: "amd64"},
		Region:   "local",
		Labels:   Labels,
		UserData: "#cloud-config\n# $(not run) `nor this`; 'quotes' \"too\"\n",
		Volumes:  []providers.Volume{{Kind: "home", SizeBytes: 1 << 30, MountPath: "/home"}},
	}).Decode(&created)
	if err != nil {
		t.Fatal(err)
	}
	id := created.InstanceID
	c.status(id, providers.StateRunning)

	c.must(providers.Request{Mode: providers.ModeStop, InstanceID: id})
	c.status(id, providers.StateStopped)
	c.must(providers.Request{Mode: providers.ModeStart, InstanceID: id})
	c.status(id, providers.StateRunning)

	list := &caller{t: t, p: p}
	var listed providers.ListResult
	if err := list.must(providers.Request{Mode: providers.ModeList, Labels: Labels}).Decode(&listed); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, in := range listed.Instances {
		if in.InstanceID == id {
			found = true
			for k, v := range Labels {
				if in.Labels[k] != v {
					t.Errorf("listed labels = %v, want %v", in.Labels, Labels)
				}
			}
		}
	}
	if !found {
		t.Errorf("list = %+v, missing %s", listed.Instances, id)
	}

	c.must(providers.Request{Mode: providers.ModeDestroy, InstanceID: id})
	c.status(id, providers.StateGone)
	// Destroying what is gone succeeds, so a retried terminate does.
	c.must(providers.Request{Mode: providers.ModeDestroy, InstanceID: id})
}

func otherModes(t tb, p providers.Provider) {
	vol := &providers.Volume{ID: "vol-1", Kind: "data", SizeBytes: 1 << 30, MountPath: "/workspace"}
	for _, req := range []providers.Request{
		{Mode: providers.ModeVolumeCreate, Region: "local", Labels: Labels, Volume: vol},
		{Mode: providers.ModeVolumeAttach, InstanceID: "i-0", Volume: vol},
		{Mode: providers.ModeVolumeDetach, InstanceID: "i-0", Volume: vol},
		{Mode: providers.ModeVolumeResize, Volume: vol},
		{Mode: providers.ModeVolumeDelete, Volume: vol},
		{Mode: providers.ModeSnapshotCreate, Volume: vol, Labels: Labels},
		{Mode: providers.ModeSnapshotDelete, SnapshotID: "snap-1"},
		{Mode: providers.ModeVolumeFromSnapshot, SnapshotID: "snap-1", Region: "local", Labels: Labels, Volume: vol},
		{Mode: providers.ModeRegions},
		{Mode: providers.ModeSizes, Region: "local"},
	} {
		c := &caller{t: t, p: p}
		_, err := c.call(req)
		if err == nil {
			continue
		}
		var pe *providers.Error
		if !errors.Is(err, providers.ErrUnsupported) || !errors.As(err, &pe) || pe.Kind != providers.KindUnsupported {
			t.Errorf("%s: err = %v, want a result or ErrUnsupported", req.Mode, err)
		}
	}
}

func cancelled(t tb, p providers.Provider) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := p.Call(ctx, providers.Request{Version: providers.ContractVersion, Provider: "conformance", Mode: providers.ModeRegions})
	var pe *providers.Error
	if !errors.As(err, &pe) || pe.Kind != providers.KindCancelled || pe.Degrades() {
		t.Errorf("cancelled call: err = %v, want KindCancelled", err)
	}
}
