package providertest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers"
)

// recorder is a tb that records failures; Fatal stops the check with a
// panic that check recovers. check runs its cleanups at the end.
type recorder struct {
	failures []string
	cleanups []func()
}

type fatal struct{}

func (r *recorder) Helper() {}
func (r *recorder) Errorf(format string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}
func (r *recorder) Fatalf(format string, args ...any) {
	r.Errorf(format, args...)
	panic(fatal{})
}
func (r *recorder) Fatal(args ...any) { r.Fatalf("%s", fmt.Sprint(args...)) }
func (r *recorder) Cleanup(fn func()) { r.cleanups = append(r.cleanups, fn) }

// check runs a suite check and returns its failures.
func check(fn func(tb, providers.Provider), p providers.Provider) (failures []string) {
	r := &recorder{}
	defer func() {
		v := recover()
		for i := len(r.cleanups) - 1; i >= 0; i-- {
			r.cleanups[i]()
		}
		if v != nil {
			if _, ok := v.(fatal); !ok {
				panic(v)
			}
		}
		failures = r.failures
	}()
	fn(r, p)
	return r.failures
}

// broken wraps a Fake, changing the answers of some modes.
type broken struct {
	Fake
	answer func(req providers.Request, resp providers.Response, err error) (providers.Response, error)
}

func (b *broken) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	resp, err := b.Fake.Call(ctx, req)
	return b.answer(req, resp, err)
}

func with(mode providers.Mode, result string, err error) *broken {
	return &broken{answer: func(req providers.Request, resp providers.Response, e error) (providers.Response, error) {
		if req.Mode != mode {
			return resp, e
		}
		if err != nil {
			return providers.Response{}, err
		}
		resp.Result = json.RawMessage(result)
		return resp, nil
	}}
}

// detachesOnce is a provider that lists modes, and has a detach only the
// first time it is asked for one.
func detachesOnce(modes []providers.Mode) *broken {
	n := 0
	return &broken{Fake: Fake{Volumes: true, Modes: modes}, answer: func(req providers.Request, resp providers.Response, err error) (providers.Response, error) {
		if req.Mode == providers.ModeVolumeDetach {
			if n++; n > 1 {
				return providers.Response{}, &providers.Error{Mode: req.Mode, Kind: providers.KindUnsupported, Err: providers.ErrUnsupported}
			}
		}
		return resp, err
	}}
}

func TestSuiteCatchesBrokenProviders(t *testing.T) {
	t.Parallel()
	// has are the modes a plain Fake has.
	has := []providers.Mode{providers.ModeCreate, providers.ModeStart, providers.ModeStop, providers.ModeDestroy, providers.ModeStatus,
		providers.ModeList, providers.ModeRegions, providers.ModeSizes}
	for _, tc := range []struct {
		name  string
		check func(tb, providers.Provider)
		p     providers.Provider
	}{
		{"create fails", lifecycle, with(providers.ModeCreate, "", errors.New("no"))},
		{"create without an id", lifecycle, with(providers.ModeCreate, `{}`, nil)},
		{"create result of the wrong type", lifecycle, with(providers.ModeCreate, `{"instance_id":1}`, nil)},
		{"status stays running", lifecycle, with(providers.ModeStatus, `{"state":"running"}`, nil)},
		{"status of the wrong type", lifecycle, with(providers.ModeStatus, `{"state":2}`, nil)},
		{"list misses the instance", lifecycle, with(providers.ModeList, `{"instances":[]}`, nil)},
		{"list drops labels", lifecycle, with(providers.ModeList, `{"instances":[{"instance_id":"i-1","state":"running","labels":{}}]}`, nil)},
		{"list of the wrong type", lifecycle, with(providers.ModeList, `{"instances":[{"instance_id":"i-1","state":"running","labels":1}]}`, nil)},
		{"a mode fails", otherModes, with(providers.ModeRegions, "", errors.New("no"))},
		{"modes misses one", otherModes, &Fake{Modes: has[:len(has)-1]}},
		{"modes has one too many", otherModes, &Fake{Modes: append(slices.Clone(has), providers.ModeVolumeDetach)}},
		{"modes misses one that answers only once", otherModes, detachesOnce(append(slices.Clone(has), providers.ModeVolumeCreate,
			providers.ModeVolumeDelete, providers.ModeVolumeAttach, providers.ModeVolumeResize))},
		{"modes lists nothing", otherModes, with(providers.ModeModes, `{}`, nil)},
		{"cancel ignored", cancelled, &broken{answer: func(providers.Request, providers.Response, error) (providers.Response, error) {
			return providers.Response{}, nil
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if failures := check(tc.check, tc.p); len(failures) == 0 {
				t.Error("the suite passed a broken provider")
			}
		})
	}
	// A working provider passes each check.
	for _, fn := range []func(tb, providers.Provider){lifecycle, otherModes, cancelled} {
		if failures := check(fn, &Fake{}); len(failures) > 0 {
			t.Errorf("failures = %v", failures)
		}
	}
	if failures := check(otherModes, &Fake{Modes: has}); len(failures) > 0 {
		t.Errorf("with modes: failures = %v", failures)
	}
}

// volumes is a Fake that also makes volumes and snapshots, answering
// each with a fresh id.
type volumes struct {
	Fake
	next int
}

func (v *volumes) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	switch req.Mode {
	case providers.ModeVolumeCreate, providers.ModeVolumeFromSnapshot:
		v.next++
		v.calls = append(v.calls, req)
		// A state blob, which later calls about the volume are handed.
		return providers.Response{Result: json.RawMessage(fmt.Sprintf(`{"volume_id":"v-%d"}`, v.next)),
			State: providers.StateChange{Set: true, Value: json.RawMessage(fmt.Sprintf(`{"n":%d}`, v.next))}}, nil
	case providers.ModeSnapshotCreate:
		v.calls = append(v.calls, req)
		return providers.Response{Result: json.RawMessage(`{"snapshot_id":"s-1"}`),
			State: providers.StateChange{Set: true, Value: json.RawMessage(`{"n":0}`)}}, nil
	case providers.ModeVolumeDelete, providers.ModeSnapshotDelete:
		v.calls = append(v.calls, req)
		return providers.Response{}, nil
	}
	return v.Fake.Call(ctx, req)
}

func TestSuiteUsesWhatTheProviderMade(t *testing.T) {
	t.Parallel()
	v := &volumes{}
	o := Options{Region: "east"}.withDefaults()
	if failures := check(o.otherModes, v); len(failures) > 0 {
		t.Fatalf("failures = %v", failures)
	}
	got := map[providers.Mode][]string{}
	for _, req := range v.Calls() {
		if req.Region != "east" && req.Mode != providers.ModeRegions && req.Mode != providers.ModeModes && req.Mode != providers.ModeDestroy {
			t.Errorf("%s: region = %q, want east", req.Mode, req.Region)
		}
		id := req.SnapshotID
		if req.Volume != nil && id == "" {
			id = req.Volume.ID
		}
		got[req.Mode] = append(got[req.Mode], id)
	}
	want := map[providers.Mode][]string{
		providers.ModeVolumeCreate:       {"vol-1"},
		providers.ModeVolumeAttach:       {"v-1"},
		providers.ModeVolumeDetach:       {"v-1", "v-1"},
		providers.ModeVolumeResize:       {"v-1"},
		providers.ModeSnapshotCreate:     {"v-1"},
		providers.ModeVolumeFromSnapshot: {"s-1"},
		providers.ModeSnapshotDelete:     {"s-1"},
		providers.ModeVolumeDelete:       {"v-2", "v-1"},
	}
	for mode, ids := range want {
		if fmt.Sprint(got[mode]) != fmt.Sprint(ids) {
			t.Errorf("%s: ids = %v, want %v", mode, got[mode], ids)
		}
	}
}

func TestSuiteNamesVolumeResources(t *testing.T) {
	t.Parallel()
	v := &volumes{}
	if failures := check(otherModes, v); len(failures) > 0 {
		t.Fatalf("failures = %v", failures)
	}
	var got []string
	for _, req := range v.Calls() {
		if req.ProviderID != ProviderID {
			t.Errorf("%s: provider id = %q", req.Mode, req.ProviderID)
		}
		got = append(got, string(req.Mode)+" "+req.Resource+" "+string(req.State))
		if (req.Mode == providers.ModeVolumeAttach || req.Mode == providers.ModeVolumeDetach) && req.InstanceID != "i-1" {
			t.Errorf("%s: instance = %q, want the suite's server", req.Mode, req.InstanceID)
		}
	}
	want := []string{
		"volume-create volume:vol-1 ",
		"create vm:vm-2 ",
		`volume-attach volume:vol-1 {"n":1}`,
		`volume-detach volume:vol-1 {"n":1}`,
		`volume-detach volume:vol-1 {"n":1}`,
		`destroy vm:vm-2 {"instance_id":"i-1"}`,
		`volume-resize volume:vol-1 {"n":1}`,
		"snapshot-create snapshot:snap-1 ",
		"volume-from-snapshot volume:vol-2 ",
		`snapshot-delete snapshot:snap-1 {"n":0}`,
		`volume-delete volume:vol-2 {"n":2}`,
		`volume-delete volume:vol-1 {"n":1}`,
		"regions  ",
		"sizes  ",
		"modes  ",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("calls =\n%q\nwant\n%q", got, want)
	}
}

func TestSuiteSendsTheTemplateToVolumeModes(t *testing.T) {
	t.Parallel()
	v := &volumes{}
	tpl := &providers.Template{Image: "other", ProviderOptions: map[string]string{"storage": "bind"}}
	if failures := check(Options{Template: tpl}.withDefaults().otherModes, v); len(failures) > 0 {
		t.Fatalf("failures = %v", failures)
	}
	n := 0
	for _, req := range v.Calls() {
		if req.Mode == providers.ModeVolumeCreate || req.Mode == providers.ModeVolumeFromSnapshot {
			n++
			if req.Template != tpl {
				t.Errorf("%s: template = %+v, want the suite's", req.Mode, req.Template)
			}
		}
	}
	if n != 2 {
		t.Errorf("volume calls = %d, want 2", n)
	}
}

func TestSuiteCleansUpWhenACheckStops(t *testing.T) {
	t.Parallel()
	// The instance: status never leaves running, so lifecycle stops after
	// create, and its cleanup destroys what was made.
	f := with(providers.ModeStatus, `{"state":"running"}`, nil)
	if failures := check(lifecycle, f); len(failures) == 0 {
		t.Fatal("the suite passed a broken provider")
	}
	calls := f.Calls()
	if last := calls[len(calls)-1]; last.Mode != providers.ModeDestroy || last.InstanceID != "i-1" || len(last.State) == 0 {
		t.Errorf("last call = %+v, want a destroy of i-1 with its state", last)
	}

	// The volumes: a bad snapshot result stops otherModes; the volume it
	// made is deleted, once.
	v := &badSnapshot{}
	if failures := check(otherModes, v); len(failures) == 0 {
		t.Fatal("the suite passed a broken provider")
	}
	var deleted []string
	for _, req := range v.Calls() {
		if req.Mode == providers.ModeVolumeDelete {
			deleted = append(deleted, req.Volume.ID)
		}
	}
	if fmt.Sprint(deleted) != "[v-1]" {
		t.Errorf("deleted = %v, want [v-1]", deleted)
	}

	// A run that finishes leaves nothing for its cleanups.
	f = &broken{answer: func(_ providers.Request, resp providers.Response, err error) (providers.Response, error) {
		return resp, err
	}}
	if failures := check(lifecycle, f); len(failures) > 0 {
		t.Fatalf("failures = %v", failures)
	}
	destroys := 0
	for _, req := range f.Calls() {
		if req.Mode == providers.ModeDestroy {
			destroys++
		}
	}
	if destroys != 2 {
		t.Errorf("destroys = %d, want the suite's 2", destroys)
	}
}

// badSnapshot makes volumes and answers snapshot-create with a result
// that isn't one.
type badSnapshot struct{ volumes }

func (b *badSnapshot) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	if req.Mode == providers.ModeSnapshotCreate {
		return providers.Response{Result: json.RawMessage(`{"snapshot_id":1}`)}, nil
	}
	return b.volumes.Call(ctx, req)
}

func TestRunWithTemplate(t *testing.T) {
	t.Parallel()
	tpl := &providers.Template{Image: "other", Size: "large"}
	f := &Fake{}
	labels := map[string]string{"tidepool.installation": "mine"}
	RunWith(t, func(*testing.T) providers.Provider { return f }, Options{Template: tpl, Region: "remote", Labels: labels})
	for _, req := range f.Calls() {
		if req.Mode == providers.ModeCreate && (req.Template != tpl || req.Region != "remote" ||
			req.Labels["tidepool.installation"] != "mine" || req.Labels["tidepool.vm"] != "vm-1") {
			t.Errorf("create = %+v", req)
		}
	}
	if len(labels) != 1 {
		t.Errorf("the suite changed the caller's labels: %v", labels)
	}
}

func TestCheckRethrowsOtherPanics(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() != "boom" {
			t.Error("the panic was swallowed")
		}
	}()
	check(func(tb, providers.Provider) { panic("boom") }, &Fake{})
}

func TestFakeListFiltersByLabels(t *testing.T) {
	t.Parallel()
	f := &Fake{}
	ctx := context.Background()
	for _, env := range []string{"a", "b"} {
		if _, err := f.Call(ctx, providers.Request{Mode: providers.ModeCreate, Labels: map[string]string{"env": env}}); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := f.Call(ctx, providers.Request{Mode: providers.ModeList, Labels: map[string]string{"env": "b"}})
	if err != nil {
		t.Fatal(err)
	}
	var list providers.ListResult
	if err := resp.Decode(&list); err != nil || len(list.Instances) != 1 || list.Instances[0].InstanceID != "i-2" {
		t.Errorf("list = %+v, %v", list, err)
	}
}
