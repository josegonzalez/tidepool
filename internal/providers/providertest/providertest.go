package providertest

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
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
	// Labels are put on everything the suite makes, so a test can sweep
	// what a failed run leaves by them; Labels when nil.
	Labels map[string]string
}

func (o Options) withDefaults() Options {
	if o.Template == nil {
		o.Template = &providers.Template{ID: "tpl", Version: 1, Image: "image-1", Size: "small", Arch: "amd64"}
	}
	if o.Region == "" {
		o.Region = "local"
	}
	if o.Labels == nil {
		o.Labels = Labels
	}
	return o
}

// labelsFor is o's labels for the server vm.
func (o Options) labelsFor(vm string) map[string]string {
	out := maps.Clone(o.Labels)
	out["tidepool.vm"] = vm
	return out
}

// RunWith is Run with the template and region o gives, for a provider
// that makes real instances.
func RunWith(t *testing.T, newProvider Factory, o Options) {
	o = o.withDefaults()
	// Each subtest has its own provider, and its instances their own
	// labels and resources, so they run side by side: against a real
	// provider, each takes a while.
	t.Run("lifecycle", func(t *testing.T) { t.Parallel(); o.lifecycle(t, newProvider(t)) })
	t.Run("other modes", func(t *testing.T) { t.Parallel(); o.otherModes(t, newProvider(t)) })
	t.Run("cancelled", func(t *testing.T) { t.Parallel(); cancelled(t, newProvider(t)) })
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
	labels := o.labelsFor("vm-1")
	var created providers.CreateResult
	err := c.must(providers.Request{
		Mode:     providers.ModeCreate,
		VM:       &providers.VM{ID: "vm-1", Name: "conformance", Owner: "alice"},
		Template: o.Template,
		Region:   o.Region,
		Labels:   labels,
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
				ProviderID: ProviderID, Resource: Resource, Mode: providers.ModeDestroy, InstanceID: id, State: c.state})
		}
	})
	c.status(id, providers.StateRunning)

	c.must(providers.Request{Mode: providers.ModeStop, InstanceID: id})
	c.status(id, providers.StateStopped)
	c.must(providers.Request{Mode: providers.ModeStart, InstanceID: id})
	c.status(id, providers.StateRunning)

	list := &caller{t: t, p: p}
	var listed providers.ListResult
	if err := list.must(providers.Request{Mode: providers.ModeList, Labels: labels}).Decode(&listed); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, in := range listed.Instances {
		if in.InstanceID == id {
			found = true
			for k, v := range labels {
				if in.Labels[k] != v {
					t.Errorf("listed labels = %v, want %v", in.Labels, labels)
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

// The resources of the suite's volume and snapshot calls, as the Service
// names them: the volume it makes, the one it restores from the
// snapshot, the snapshot, and the server the volume is attached to.
const (
	VolumeResource   = "volume:vol-1"
	RestoredResource = "volume:vol-2"
	SnapshotResource = "snapshot:snap-1"
	AttachResource   = "vm:vm-2"
)

// otherModes calls every mode but the instance's own, each answering a
// valid result or ErrUnsupported, and modes lists the supported ones. The volume and snapshot modes are asked
// about the volume and snapshot the provider made, when it makes them,
// with the suite's template, each call naming its resource and handed
// the state blob its resource's last call returned, as the Service does.
// A volume it made is attached to, and detached from, a server it makes
// for that. What the suite made is deleted at the end, or by a cleanup
// when a check stops early.
func (o Options) otherModes(t tb, p providers.Provider) {
	labels := o.labelsFor("vm-2")
	vol := &providers.Volume{ID: "vol-1", Kind: "data", SizeBytes: 1 << 30, MountPath: "/workspace"}
	snapshotID := "snap-1"
	callers := map[string]*caller{}
	callerFor := func(resource string) *caller {
		if callers[resource] == nil {
			callers[resource] = &caller{t: t, p: p, resource: resource}
		}
		return callers[resource]
	}
	// supports is whether the provider has each mode, once for each call: a
	// server's own, which lifecycle calls, and those called here.
	supports := map[providers.Mode][]bool{}
	for _, m := range []providers.Mode{providers.ModeCreate, providers.ModeStart, providers.ModeStop, providers.ModeDestroy,
		providers.ModeStatus, providers.ModeList} {
		supports[m] = []bool{true}
	}
	call := func(resource string, req providers.Request) providers.Response {
		t.Helper()
		resp, err := callerFor(resource).call(req)
		supports[req.Mode] = append(supports[req.Mode], !errors.Is(err, providers.ErrUnsupported))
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
	// pending is what the provider made and the suite hasn't deleted
	// yet, by resource.
	pending := map[string]providers.Request{}
	t.Cleanup(func() {
		for resource, req := range pending {
			req.Version, req.Provider = providers.ContractVersion, "conformance"
			req.ProviderID, req.Resource, req.State = ProviderID, resource, callerFor(resource).state
			_, _ = p.Call(context.Background(), req)
		}
	})
	del := func(resource string, req providers.Request) {
		t.Helper()
		call(resource, req)
		delete(pending, resource)
	}
	instance, destroy := "i-0", func() {}
	if v := made(call(VolumeResource, providers.Request{Mode: providers.ModeVolumeCreate, Template: o.Template, Region: o.Region, Labels: labels, Volume: vol})); v != nil {
		vol = v
		pending[VolumeResource] = providers.Request{Mode: providers.ModeVolumeDelete, Region: o.Region, Volume: v}
		// A server to attach it to, destroyed before the volumes are
		// deleted: its cleanup, registered last, runs first.
		server := callerFor(AttachResource)
		var created providers.CreateResult
		if err := server.must(providers.Request{Mode: providers.ModeCreate, VM: &providers.VM{ID: "vm-2", Name: "attach", Owner: "alice"},
			Template: o.Template, Region: o.Region, Labels: labels}).Decode(&created); err != nil {
			t.Fatal(err)
		}
		instance = created.InstanceID
		destroyed := false
		destroy = func() {
			if !destroyed {
				destroyed = true
				_, _ = p.Call(context.Background(), providers.Request{Version: providers.ContractVersion, Provider: "conformance",
					ProviderID: ProviderID, Resource: AttachResource, Mode: providers.ModeDestroy, InstanceID: instance, State: server.state})
			}
		}
		t.Cleanup(destroy)
	}
	call(VolumeResource, providers.Request{Mode: providers.ModeVolumeAttach, InstanceID: instance, Region: o.Region, Volume: vol})
	call(VolumeResource, providers.Request{Mode: providers.ModeVolumeDetach, InstanceID: instance, Region: o.Region, Volume: vol})
	// A retry may detach a volume that is detached already (§7.3).
	call(VolumeResource, providers.Request{Mode: providers.ModeVolumeDetach, InstanceID: instance, Region: o.Region, Volume: vol})
	destroy()
	call(VolumeResource, providers.Request{Mode: providers.ModeVolumeResize, Region: o.Region, Volume: vol})
	var snap providers.SnapshotResult
	if call(SnapshotResource, providers.Request{Mode: providers.ModeSnapshotCreate, Region: o.Region, Volume: vol, Labels: labels}).Decode(&snap) == nil && snap.SnapshotID != "" {
		snapshotID = snap.SnapshotID
		pending[SnapshotResource] = providers.Request{Mode: providers.ModeSnapshotDelete, Region: o.Region, SnapshotID: snapshotID}
	}
	restored := made(call(RestoredResource, providers.Request{Mode: providers.ModeVolumeFromSnapshot, SnapshotID: snapshotID, Template: o.Template, Region: o.Region, Labels: Labels, Volume: vol}))
	if restored != nil {
		pending[RestoredResource] = providers.Request{Mode: providers.ModeVolumeDelete, Region: o.Region, Volume: restored}
	}
	del(SnapshotResource, providers.Request{Mode: providers.ModeSnapshotDelete, Region: o.Region, SnapshotID: snapshotID})
	if restored != nil {
		del(RestoredResource, providers.Request{Mode: providers.ModeVolumeDelete, Region: o.Region, Volume: restored})
	}
	del(VolumeResource, providers.Request{Mode: providers.ModeVolumeDelete, Region: o.Region, Volume: vol})
	call("", providers.Request{Mode: providers.ModeRegions})
	call("", providers.Request{Mode: providers.ModeSizes, Region: o.Region})
	// A provider that lists its modes lists those it has, no more and no
	// less: a terminate relies on it (§7.4.5).
	var listed providers.ModesResult
	if err := call("", providers.Request{Mode: providers.ModeModes}).Decode(&listed); err != nil || !supports[providers.ModeModes][0] {
		return
	}
	for mode, answers := range supports {
		if in := slices.Contains(listed.Modes, mode); mode != providers.ModeModes && slices.Contains(answers, !in) {
			t.Errorf("modes = %v, but whether it has %s is %v", listed.Modes, mode, answers)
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
