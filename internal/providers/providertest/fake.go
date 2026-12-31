// Package providertest has the conformance suite every provider type
// passes (Run), and Fake, an in-memory provider for the tests of code
// that calls providers.
package providertest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/josegonzalez/tidepool/internal/providers"
)

// Fake is an in-memory provider. It supports the instance modes, regions
// and sizes, and answers the volume modes unsupported unless Volumes is
// set, and the snapshot modes unless Snapshots is set too. Its
// state blob for an instance is {"instance_id": id}, and a call for an
// instance whose state doesn't match fails, so a caller that doesn't
// hand the state back is caught. It is safe for concurrent use.
type Fake struct {
	// Name is the provider's name in errors; "fake" when empty.
	Name string
	// NoStartUserData makes start leave the request's user-data
	// undelivered, as a provider that can't deliver it does (§7.4.5).
	NoStartUserData bool
	// Volumes makes it support volume-create, volume-delete, and, unless
	// NoAttach is set, volume-attach, volume-detach and volume-resize, as
	// a provider whose volumes are made apart from instances and mounted
	// from the ids in a create request. NoAttach answers the three
	// unsupported, as the Docker example does (§7.3.5).
	Volumes  bool
	NoAttach bool
	// InUse has volume-detach fail while the volume's instance runs, as a
	// provider that refuses to detach a volume in use does.
	InUse bool
	// SlowStop is how many times status still says that an instance runs
	// after a stop of it returned.
	SlowStop int
	// Snapshots makes it support snapshot-create, snapshot-delete and
	// volume-from-snapshot (§7.29), with Volumes.
	Snapshots bool
	// Modes is what modes answers; it is unsupported when empty, as with a
	// provider written before there was one.
	Modes []providers.Mode
	// Unfinished makes a create that fails leave something behind that has
	// no instance id: list reports it as pending until a create of the
	// resource succeeds or a destroy, as OpenTofu does (§7.3.2).
	Unfinished bool
	// Gone are the instances that status says are gone though list still
	// shows them, as when one of the two lags. Set it while nothing calls.
	Gone map[string]bool

	mu sync.Mutex
	// unfinished are the labels of what failed creates left, by resource.
	unfinished map[string]map[string]string
	snapshots  map[string]*FakeSnapshot
	snapSize   int64
	monthly    float64
	volumes    map[string]*FakeVolume
	hourly     float64
	next       int
	instances  map[string]*fakeInstance
	calls      []providers.Request
	fail       map[providers.Mode][]error
	hang       *fakeHang
}

type fakeHang struct {
	mode providers.Mode

	started, expire, release chan struct{}
}

// HangNext makes the next call hold until its context ends, its Hang's
// Expire runs out its timeout, or its Release lets it go on as usual.
func (f *Fake) HangNext() Hang { return f.HangOn("") }

// HangOn is HangNext for the next call of mode, or of any for "".
func (f *Fake) HangOn(mode providers.Mode) Hang {
	f.mu.Lock()
	defer f.mu.Unlock()
	h := &fakeHang{mode: mode, started: make(chan struct{}), expire: make(chan struct{}), release: make(chan struct{})}
	f.hang = h
	return Hang{Started: h.started, Expire: func() { close(h.expire) }, Release: func() { close(h.release) }}
}

// hold holds a call for h, returning nil once it is released.
func (f *Fake) hold(ctx context.Context, mode providers.Mode, h *fakeHang) error {
	close(h.started)
	select {
	case <-h.release:
		return nil
	case <-h.expire:
		return f.err(mode, providers.KindTimeout, errors.New("timed out"))
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return f.err(mode, providers.KindTimeout, ctx.Err())
		}
		return f.err(mode, providers.KindCancelled, ctx.Err())
	}
}

type fakeInstance struct {
	state  string
	labels map[string]string
	// stopping is how many times status still says a stopped one runs.
	stopping int
}

// FakeRegions and FakeSizes are what the Fake reports.
var (
	FakeRegions = []string{"local", "remote"}
	FakeSizes   = []string{"small", "large"}
)

func (f *Fake) name() string {
	if f.Name == "" {
		return "fake"
	}
	return f.Name
}

// FailNext makes the next calls of mode fail with errs, in order; an
// *providers.Error is returned as it is, and any other error as an
// *providers.Error of KindExit wrapping it.
func (f *Fake) FailNext(mode providers.Mode, errs ...error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail == nil {
		f.fail = map[providers.Mode][]error{}
	}
	f.fail[mode] = append(f.fail[mode], errs...)
}

// SetLabels gives an instance other labels than its create did.
func (f *Fake) SetLabels(id string, labels map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.instances[id].labels = maps.Clone(labels)
}

// Calls returns the requests the Fake has been given.
func (f *Fake) Calls() []providers.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *Fake) err(mode providers.Mode, kind providers.Kind, err error) error {
	return &providers.Error{Provider: f.name(), Mode: mode, Kind: kind, Err: err}
}

type fakeState struct {
	InstanceID string `json:"instance_id"`
}

func result(v any, state *string) providers.Response {
	b, _ := json.Marshal(v)
	resp := providers.Response{Result: b}
	if state != nil {
		resp.State.Set = true
		if *state != "" {
			s, _ := json.Marshal(fakeState{InstanceID: *state})
			resp.State.Value = s
		}
	}
	return resp
}

// SetHourlyCents makes create and start report a cost estimate of
// cents an hour (§7.21.2); 0, the default, reports none.
func (f *Fake) SetHourlyCents(cents float64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hourly = cents
}

// costed adds the cost estimate SetHourlyCents asked for to resp, checked
// as a provider's response is (a rate out of range is dropped with why).
func (f *Fake) costed(resp providers.Response) providers.Response {
	if f.hourly != 0 {
		resp.CostEstimate, resp.CostProblem = providers.CheckEstimate(&providers.CostEstimate{HourlyCents: f.hourly})
	}
	return resp
}

// volumesCosted adds the monthly rate SetVolumeMonthlyCents asked for
// to a create's estimate, for each volume of the request with an id.
func (f *Fake) volumesCosted(resp providers.Response, vols []providers.Volume) providers.Response {
	if f.monthly == 0 {
		return resp
	}
	est := providers.CostEstimate{MonthlyCents: map[string]float64{}}
	if resp.CostEstimate != nil {
		est = *resp.CostEstimate
		est.MonthlyCents = map[string]float64{}
	}
	for _, v := range vols {
		if v.ID != "" {
			est.MonthlyCents[v.ID] = f.monthly
		}
	}
	if len(est.MonthlyCents) > 0 {
		resp.CostEstimate, resp.CostProblem = providers.CheckEstimate(&est)
	}
	return resp
}

// Call runs req.
func (f *Fake) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	if h := f.hang; h != nil && (h.mode == "" || h.mode == req.Mode) {
		f.hang = nil
		f.mu.Unlock()
		if err := f.hold(ctx, req.Mode, h); err != nil {
			return providers.Response{}, err
		}
		f.mu.Lock()
	}
	defer f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return providers.Response{}, f.err(req.Mode, providers.KindCancelled, err)
	}
	if errs := f.fail[req.Mode]; len(errs) > 0 {
		f.fail[req.Mode] = errs[1:]
		if f.Unfinished && req.Mode == providers.ModeCreate {
			if f.unfinished == nil {
				f.unfinished = map[string]map[string]string{}
			}
			f.unfinished[req.Resource] = maps.Clone(req.Labels)
		}
		if pe, ok := errors.AsType[*providers.Error](errs[0]); ok {
			return providers.Response{}, pe
		}
		return providers.Response{}, f.err(req.Mode, providers.KindExit, errs[0])
	}
	if f.instances == nil {
		f.instances = map[string]*fakeInstance{}
	}
	if req.Mode == providers.ModeCreate || req.Mode == providers.ModeDestroy {
		delete(f.unfinished, req.Resource)
	}
	switch req.Mode {
	case providers.ModeCreate:
		f.next++
		id := fmt.Sprintf("i-%d", f.next)
		for _, v := range req.Volumes {
			if v.ID == "" {
				continue
			}
			if vol := f.volumes[v.ID]; vol == nil || (vol.Instance != "" && f.instances[vol.Instance] != nil) {
				f.next--
				return providers.Response{}, f.err(req.Mode, providers.KindExit, fmt.Errorf("volume %q is missing or attached", v.ID))
			}
		}
		f.instances[id] = &fakeInstance{state: providers.StateRunning, labels: maps.Clone(req.Labels)}
		for _, v := range req.Volumes {
			if v.ID != "" {
				f.volumes[v.ID].Instance = id
			}
		}
		resp := f.costed(result(providers.CreateResult{InstanceID: id, Addresses: providers.Addresses{Private: []string{"10.0.0.1"}}}, &id))
		return f.volumesCosted(resp, req.Volumes), nil
	case providers.ModeStart, providers.ModeStop, providers.ModeDestroy, providers.ModeStatus:
		return f.instanceCall(req)
	case providers.ModeList:
		out := providers.ListResult{Instances: []providers.Instance{}}
		for _, id := range slices.Sorted(maps.Keys(f.instances)) {
			in := f.instances[id]
			if matches(in.labels, req.Labels) {
				out.Instances = append(out.Instances, providers.Instance{InstanceID: id, State: in.state, Labels: maps.Clone(in.labels)})
			}
		}
		for _, res := range slices.Sorted(maps.Keys(f.unfinished)) {
			if matches(f.unfinished[res], req.Labels) {
				out.Instances = append(out.Instances, providers.Instance{State: providers.StatePending, Labels: maps.Clone(f.unfinished[res])})
			}
		}
		return result(out, nil), nil
	case providers.ModeVolumeCreate, providers.ModeVolumeDelete:
		if f.Volumes {
			return f.volumeCall(req)
		}
	case providers.ModeSnapshotCreate, providers.ModeSnapshotDelete, providers.ModeVolumeFromSnapshot:
		if f.Volumes && f.Snapshots {
			return f.snapshotCall(req)
		}
	case providers.ModeVolumeAttach, providers.ModeVolumeDetach, providers.ModeVolumeResize:
		if f.Volumes && !f.NoAttach {
			return f.volumeCall(req)
		}
	case providers.ModeRegions:
		return result(providers.RegionsResult{Regions: FakeRegions}, nil), nil
	case providers.ModeSizes:
		return result(providers.SizesResult{Sizes: FakeSizes}, nil), nil
	case providers.ModeModes:
		if len(f.Modes) > 0 {
			return result(providers.ModesResult{Modes: f.Modes}, nil), nil
		}
	}
	return providers.Response{}, f.err(req.Mode, providers.KindUnsupported, providers.ErrUnsupported)
}

func (f *Fake) instanceCall(req providers.Request) (providers.Response, error) {
	var st fakeState
	if len(req.State) > 0 {
		if err := json.Unmarshal(req.State, &st); err != nil {
			return providers.Response{}, f.err(req.Mode, providers.KindExit, fmt.Errorf("the state is invalid: %w", err))
		}
	}
	in := f.instances[req.InstanceID]
	// An instance's calls must be handed the state its create returned;
	// once it is gone there is none.
	if (in != nil || len(req.State) > 0) && st.InstanceID != req.InstanceID {
		return providers.Response{}, f.err(req.Mode, providers.KindExit,
			fmt.Errorf("the state names instance %q, not %q", st.InstanceID, req.InstanceID))
	}
	if in == nil {
		switch req.Mode {
		case providers.ModeStatus:
			return result(providers.StatusResult{State: providers.StateGone}, nil), nil
		case providers.ModeDestroy:
			return result(struct{}{}, nil), nil
		}
		return providers.Response{}, f.err(req.Mode, providers.KindExit, fmt.Errorf("no instance %q", req.InstanceID))
	}
	switch req.Mode {
	case providers.ModeStart:
		in.state = providers.StateRunning
		if req.UserData != "" && !f.NoStartUserData {
			return f.costed(result(providers.StartResult{UserDataDelivered: true}, nil)), nil
		}
		return f.costed(result(struct{}{}, nil)), nil
	case providers.ModeStop:
		in.state, in.stopping = providers.StateStopped, f.SlowStop
	case providers.ModeDestroy:
		delete(f.instances, req.InstanceID)
		// Its volumes are kept, no longer attached.
		for _, v := range f.volumes {
			if v.Instance == req.InstanceID {
				v.Instance = ""
			}
		}
		gone := ""
		return result(struct{}{}, &gone), nil
	case providers.ModeStatus:
		if f.Gone[req.InstanceID] {
			return result(providers.StatusResult{State: providers.StateGone}, nil), nil
		}
		if in.state == providers.StateStopped && in.stopping > 0 {
			in.stopping--
			return result(providers.StatusResult{State: providers.StateRunning}, nil), nil
		}
		return result(providers.StatusResult{State: in.state}, nil), nil
	}
	return result(struct{}{}, nil), nil
}

// Lose has the instance go without the Fake being asked, as one deleted in
// a provider's console. Its volumes stay recorded as attached to it until
// they are detached, as with a provider that keeps its own record.
func (f *Fake) Lose(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.instances, id)
}

// matches reports whether labels has every label of want.
func matches(labels, want map[string]string) bool {
	for k, v := range want {
		if labels[k] != v {
			return false
		}
	}
	return true
}
