package reconcile

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
)

func TestGuardSeesADestroy(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	v := e.running("one")
	e.call(v.ID, providers.Request{Mode: providers.ModeDestroy, InstanceID: v.InstanceID})
	other := e.orphan(ghost)
	items := e.checkNow()
	// The destroy is asked for after Relink's and Adopt's own checks
	// passed: the guard in their transactions still refuses.
	_, err := e.svc.Destroy(e.Ctx, items[0].ID)
	check(t, err)
	_, err = e.Service.Relink(e.Ctx, v.ID, vms.RelinkRequest{InstanceID: other, LabelVM: ghost, Guard: noDestroy(items[0].ID)})
	if !errors.Is(err, ErrBusy) {
		t.Errorf("Relink racing a destroy = %v", err)
	}
	req := e.adoptReq(items[0], "raced")
	req.Guard = noDestroy(items[0].ID)
	if _, err := e.Service.Adopt(e.Ctx, req); !errors.Is(err, ErrBusy) {
		t.Errorf("Adopt racing a destroy = %v", err)
	}
	// An item gone meanwhile is refused; one without a destroy passes;
	// reading can fail.
	guard := func(id string) error {
		return e.Store.Tx(e.Ctx, func(tx *sql.Tx) error { return noDestroy(id)(e.Ctx, tx) })
	}
	if err := guard("nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("guard of no item = %v", err)
	}
	if err := guard(items[1].ID); err != nil {
		t.Errorf("guard of an item without a destroy = %v", err)
	}
	e.exec(`ALTER TABLE jobs RENAME TO jobs_away`)
	if err := guard(items[0].ID); err == nil || errors.Is(err, ErrBusy) {
		t.Errorf("guard without jobs = %v", err)
	}
}

func TestRemoveAfterARelink(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	v := e.running("one")
	e.call(v.ID, providers.Request{Mode: providers.ModeDestroy, InstanceID: v.InstanceID})
	other := e.orphan(ghost)
	items := e.checkNow()
	// Re-linked by another admin after the list was read.
	if _, err := e.Service.Relink(e.Ctx, v.ID, vms.RelinkRequest{InstanceID: other, LabelVM: ghost}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Remove(e.Ctx, items[1].ID); !errors.Is(err, vms.ErrState) {
		t.Errorf("Remove of a re-linked server = %v", err)
	}
	if st, _ := e.Providers.State(e.Ctx, "fake", "vm:"+v.ID); st == nil {
		t.Error("the re-linked server's state was deleted")
	}
}

// filtering is a Fake whose list leaves out hidden, as a provider does
// for an instance whose installation label was stripped, and whose
// status reports it in state, or fails.
type filtering struct {
	providertest.Fake
	mu            sync.Mutex
	hidden, state string
	fail          bool
}

func (p *filtering) set(hidden, state string, fail bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hidden, p.state, p.fail = hidden, state, fail
}

func result(v any) providers.Response {
	b, _ := json.Marshal(v)
	return providers.Response{Result: b}
}

func (p *filtering) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	p.mu.Lock()
	hidden, state, fail := p.hidden, p.state, p.fail
	p.mu.Unlock()
	resp, err := p.Fake.Call(ctx, req)
	if err != nil || hidden == "" {
		return resp, err
	}
	switch {
	case req.Mode == providers.ModeList:
		var res providers.ListResult
		_ = resp.Decode(&res)
		res.Instances = slices.DeleteFunc(res.Instances, func(in providers.Instance) bool { return in.InstanceID == hidden })
		return result(res), nil
	case req.Mode == providers.ModeStatus && req.InstanceID == hidden && fail:
		return providers.Response{}, &providers.Error{Provider: "fake", Mode: req.Mode, Kind: providers.KindExit, Err: errors.New("status failed")}
	case req.Mode == providers.ModeStatus && req.InstanceID == hidden:
		return result(providers.StatusResult{State: state}), nil
	}
	return resp, err
}

func TestOrphanRowsAreConfirmed(t *testing.T) {
	t.Parallel()
	p := &filtering{}
	e := newEnv(t, p)
	v := e.running("one")
	// The provider leaves the instance out of its list, but it is there
	// and running: no orphan row.
	p.set(v.InstanceID, providers.StateRunning, false)
	wantKinds(t, e.checkNow())
	// Stopped behind the server's back: a state mismatch.
	p.set(v.InstanceID, providers.StateStopped, false)
	wantKinds(t, e.checkNow(), "state_mismatch "+v.InstanceID+" "+v.ID)
	// A status that fails confirms nothing.
	p.set(v.InstanceID, "", true)
	wantKinds(t, e.checkNow())
	// Gone for good: an orphan row.
	p.set(v.InstanceID, providers.StateGone, false)
	wantKinds(t, e.checkNow(), "orphan_row "+v.InstanceID+" "+v.ID)
}
