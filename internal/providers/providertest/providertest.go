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
	Cleanup(fn func())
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
	RunWith(t, newProvider, Options{})
}

// Options are what the suite asks a real provider for: a template it can
// make an instance of and a region it has.
type Options struct {
	// Template is the instance's template; an image-1 of size small on
	// amd64 when nil.
	Template *providers.Template
	// Region is where the suite makes its instance and volumes; local
	// when empty.
	Region string
}

func (o Options) withDefaults() Options {
	if o.Template == nil {
		o.Template = &providers.Template{ID: "tpl", Version: 1, Image: "image-1", Size: "small", Arch: "amd64"}
	}
	if o.Region == "" {
		o.Region = "local"
	}
	return o
}

// RunWith is Run with the template and region o gives, for a provider
// that makes real instances.
func RunWith(t *testing.T, newProvider Factory, o Options) {
	o = o.withDefaults()
	t.Run("lifecycle", func(t *testing.T) { o.lifecycle(t, newProvider(t)) })
	t.Run("other modes", func(t *testing.T) { o.otherModes(t, newProvider(t)) })
	t.Run("cancelled", func(t *testing.T) { cancelled(t, newProvider(t)) })
}

// Labels are the labels the suite puts on its instances.
var Labels = map[string]string{"tidepool.installation": "conformance", "tidepool.vm": "vm-1"}

// ProviderID is the provider id the suite's calls give, and Resource
// the resource of its instance's calls, as the Service sets them.
const (
	ProviderID = "conformance-id"
	Resource   = "vm:vm-1"
)

// caller threads one resource's state blob between calls, as the
// Service does. Its calls are about resource; "" for none.
type caller struct {
	t        tb
	p        providers.Provider
	state    json.RawMessage
	resource string
}

func (c *caller) call(req providers.Request) (providers.Response, error) {
	c.t.Helper()
	req.Version, req.Provider, req.State = providers.ContractVersion, "conformance", c.state
	req.ProviderID, req.Resource = ProviderID, c.resource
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

func lifecycle(t tb, p providers.Provider) { Options{}.withDefaults().lifecycle(t, p) }

func (o Options) lifecycle(t tb, p providers.Provider) {
	c := &caller{t: t, p: p, resource: Resource}
	var created providers.CreateResult
	err := c.must(providers.Request{
		Mode:     providers.ModeCreate,
		VM:       &providers.VM{ID: "vm-1", Name: "conformance", Owner: "alice"},
		Template: o.Template,
		Region:   o.Region,
		Labels:   Labels,
		UserData: "#cloud-config\n# $(not run) `nor this`; 'quotes' \"too\"\n",
		Volumes:  []providers.Volume{{Kind: "home", SizeBytes: 1 << 30, MountPath: "/home"}},
	}).Decode(&created)
	if err != nil {
		t.Fatal(err)
	}
	id := created.InstanceID
	// A check that stops early still removes the instance, with the state
	// blob the last call returned.
	destroyed := false
	t.Cleanup(func() {
		if !destroyed {
			_, _ = p.Call(context.Background(), providers.Request{Version: providers.ContractVersion, Provider: "conformance",
				Mode: providers.ModeDestroy, InstanceID: id, State: c.state})
		}
	})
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
	destroyed = true
	c.status(id, providers.StateGone)
	// Destroying what is gone succeeds, so a retried terminate does.
	c.must(providers.Request{Mode: providers.ModeDestroy, InstanceID: id})
}

func otherModes(t tb, p providers.Provider) { Options{}.withDefaults().otherModes(t, p) }

// otherModes calls every mode but the instance's own, each answering a
// valid result or ErrUnsupported. The volume and snapshot modes are asked
// about the volume and snapshot the provider made, when it makes them,
// with the suite's template, and what the suite made is deleted at the
// end, or by a cleanup when a check stops early.
func (o Options) otherModes(t tb, p providers.Provider) {
	vol := &providers.Volume{ID: "vol-1", Kind: "data", SizeBytes: 1 << 30, MountPath: "/workspace"}
	snapshotID := "snap-1"
	call := func(req providers.Request) providers.Response {
		t.Helper()
		resp, err := (&caller{t: t, p: p}).call(req)
		var pe *providers.Error
		if err != nil && (!errors.Is(err, providers.ErrUnsupported) || !errors.As(err, &pe) || pe.Kind != providers.KindUnsupported) {
			t.Errorf("%s: err = %v, want a result or ErrUnsupported", req.Mode, err)
		}
		return resp
	}
	// made returns vol with the id a volume mode answered, if it did.
	made := func(resp providers.Response) *providers.Volume {
		var r providers.VolumeResult
		if resp.Decode(&r) != nil || r.VolumeID == "" {
			return nil
		}
		v := *vol
		v.ID = r.VolumeID
		return &v
	}
	// pending is what the provider made and the suite hasn't deleted yet.
	pending := map[string]providers.Request{}
	t.Cleanup(func() {
		for _, req := range pending {
			req.Version, req.Provider = providers.ContractVersion, "conformance"
			_, _ = p.Call(context.Background(), req)
		}
	})
	del := func(req providers.Request) {
		t.Helper()
		call(req)
		delete(pending, req.SnapshotID+"/"+volumeID(req.Volume))
	}
	if v := made(call(providers.Request{Mode: providers.ModeVolumeCreate, Template: o.Template, Region: o.Region, Labels: Labels, Volume: vol})); v != nil {
		vol = v
		pending["/"+v.ID] = providers.Request{Mode: providers.ModeVolumeDelete, Region: o.Region, Volume: v}
	}
	call(providers.Request{Mode: providers.ModeVolumeAttach, InstanceID: "i-0", Region: o.Region, Volume: vol})
	call(providers.Request{Mode: providers.ModeVolumeDetach, InstanceID: "i-0", Region: o.Region, Volume: vol})
	call(providers.Request{Mode: providers.ModeVolumeResize, Region: o.Region, Volume: vol})
	var snap providers.SnapshotResult
	if call(providers.Request{Mode: providers.ModeSnapshotCreate, Region: o.Region, Volume: vol, Labels: Labels}).Decode(&snap) == nil && snap.SnapshotID != "" {
		snapshotID = snap.SnapshotID
		pending[snapshotID+"/"] = providers.Request{Mode: providers.ModeSnapshotDelete, Region: o.Region, SnapshotID: snapshotID}
	}
	restored := made(call(providers.Request{Mode: providers.ModeVolumeFromSnapshot, SnapshotID: snapshotID, Template: o.Template, Region: o.Region, Labels: Labels, Volume: vol}))
	if restored != nil {
		pending["/"+restored.ID] = providers.Request{Mode: providers.ModeVolumeDelete, Region: o.Region, Volume: restored}
	}
	del(providers.Request{Mode: providers.ModeSnapshotDelete, Region: o.Region, SnapshotID: snapshotID})
	if restored != nil {
		del(providers.Request{Mode: providers.ModeVolumeDelete, Region: o.Region, Volume: restored})
	}
	del(providers.Request{Mode: providers.ModeVolumeDelete, Region: o.Region, Volume: vol})
	call(providers.Request{Mode: providers.ModeRegions})
	call(providers.Request{Mode: providers.ModeSizes, Region: o.Region})
}

func volumeID(v *providers.Volume) string {
	if v == nil {
		return ""
	}
	return v.ID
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
