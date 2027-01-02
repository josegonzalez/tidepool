package vms_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// making is a volume or snapshot a job has the provider make.
type making struct {
	*env
	provider  *altered
	table, id string
	vm        string // the server whose create makes it, if one does
	mode      providers.Mode
	job       jobs.Job
}

// altered is a Fake whose answers after, if set, replaces.
type altered struct {
	*providertest.Fake
	after func(providers.Request, providers.Response, error) (providers.Response, error)
}

func newAltered() *altered {
	return &altered{Fake: &providertest.Fake{Name: "fake", Volumes: true, Snapshots: true}}
}

func (a *altered) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	resp, err := a.Fake.Call(ctx, req)
	if a.after != nil {
		return a.after(req, resp, err)
	}
	return resp, err
}

// makings are the three jobs that have a provider make something.
var makings = []string{vms.KindCreate, vms.KindSnapshotCreate, vms.KindVolumeRestore}

func newMaking(t *testing.T, kind string) *making {
	t.Helper()
	p := newAltered()
	e := newEnvWith(t, p)
	e.fake = p.Fake
	m := &making{env: e, provider: p}
	switch kind {
	case vms.KindCreate:
		v, job := e.create(vms.CreateRequest{})
		m.table, m.vm, m.mode, m.job = "volumes", v.ID, providers.ModeVolumeCreate, job
		// A create makes its home first.
		m.id = e.volumesOf(v.ID)[vms.VolumeHome].ID
	case vms.KindSnapshotCreate:
		_, data := e.withData()
		n, err := e.svc.TakeSnapshot(e.ctx, data.ID)
		if err != nil {
			t.Fatal(err)
		}
		m.table, m.id, m.mode, m.job = "snapshots", n.ID, providers.ModeSnapshotCreate, e.pending(kind)[0]
	case vms.KindVolumeRestore:
		_, data := e.withData()
		n := e.snapshot(data.ID)
		vol, err := e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Name: "copy"})
		if err != nil {
			t.Fatal(err)
		}
		m.table, m.id, m.mode, m.job = "volumes", vol.ID, providers.ModeVolumeFromSnapshot, e.pending(kind)[0]
	}
	return m
}

func (m *making) marked() bool {
	m.t.Helper()
	return m.count(`SELECT count(*) FROM `+m.table+` WHERE id = ? AND create_called_at IS NOT NULL`, m.id) == 1
}

// answers has f answer for the provider once it did what makes it.
func (m *making) answers(f func(providers.Response, error) (providers.Response, error)) {
	m.provider.after = func(req providers.Request, resp providers.Response, err error) (providers.Response, error) {
		if req.Mode == m.mode {
			return f(resp, err)
		}
		return resp, err
	}
}

// calls is how often the provider was asked to make it, or anything like it.
func (m *making) calls() int {
	n := 0
	for _, c := range m.fake.Calls() {
		if c.Mode == m.mode {
			n++
		}
	}
	return n
}

// end ends it without the provider having made it: a server's volume by
// terminating the server, and another by a last attempt that makes nothing.
// It returns the state it is kept in, "" when it isn't.
func (m *making) end() string {
	m.t.Helper()
	if m.vm != "" {
		m.terminated(m.vm)
	} else {
		m.fake.FailNext(m.mode, madeNothing(m.mode))
		m.job.Attempts = 3
		if err := m.svc.RunJob(m.ctx, m.job); err != nil {
			m.t.Fatal(err)
		}
	}
	if m.count(`SELECT count(*) FROM `+m.table+` WHERE id = ?`, m.id) == 0 {
		return ""
	}
	var state string
	if err := m.st.DB().QueryRow(`SELECT state FROM `+m.table+` WHERE id = ?`, m.id).Scan(&state); err != nil {
		m.t.Fatal(err)
	}
	return state
}

// attempt runs the job's first attempt, which has to fail.
func (m *making) attempt(ctx context.Context) error {
	m.t.Helper()
	m.job.Attempts = 1
	err := m.svc.RunJob(ctx, m.job)
	if err == nil {
		m.t.Fatal("the attempt worked")
	}
	return err
}

// Only a failure that is sure to have made nothing leaves nothing. After
// any other it may exist, so it is kept as lost, also when a later attempt
// makes nothing. A lost one costs its owner no storage, neither before nor
// while it is deleted, and its delete names it by its labels alone.
func TestFailureKeepsWhatMayExist(t *testing.T) {
	t.Parallel()
	failures := map[string]struct {
		err  func(providers.Mode) error
		want string
	}{
		"made nothing":  {madeNothing, ""},
		"ordinary exit": {func(providers.Mode) error { return errors.New("over the quota") }, "lost"},
		"timed out":     {timedOut, "lost"},
	}
	for _, kind := range makings {
		for name, f := range failures {
			t.Run(kind+" "+name, func(t *testing.T) {
				t.Parallel()
				m := newMaking(t, kind)
				m.fake.FailNext(m.mode, f.err(m.mode))
				_ = m.attempt(m.ctx)
				if m.marked() != (f.want != "") {
					t.Errorf("marked = %v", m.marked())
				}
				if state := m.end(); state != f.want {
					t.Fatalf("it is kept as %q, want %q", state, f.want)
				}
				if f.want == "" {
					return
				}
				var text string
				if err := m.st.DB().QueryRow(`SELECT error FROM `+m.table+` WHERE id = ?`, m.id).Scan(&text); err != nil ||
					!strings.Contains(text, "may exist at the provider, or not") {
					t.Errorf("its error = %q, %v", text, err)
				}
				before := m.storage(vmstest.Ada)
				del := vms.KindVolumeDelete
				var err error
				if m.table == "snapshots" {
					del = vms.KindSnapshotDelete
					_, err = m.svc.DeleteSnapshot(m.ctx, m.id)
				} else {
					_, err = m.svc.DeleteVolume(m.ctx, m.id)
				}
				if err != nil {
					t.Fatal(err)
				}
				if got := m.storage(vmstest.Ada); got != before {
					t.Errorf("storage while it is deleted = %d, want %d", got, before)
				}
				m.runKind(del)
				if n := m.count(`SELECT count(*) FROM `+m.table+` WHERE id = ?`, m.id); n != 0 {
					t.Error("it can't be deleted")
				}
				calls := m.fake.Calls()
				last := calls[len(calls)-1]
				label := vms.LabelVolume
				if m.table == "snapshots" {
					label = vms.LabelSnapshot
				}
				if last.SnapshotID != "" || last.Volume != nil && last.Volume.ID != "" || last.Labels[label] != m.id ||
					last.Labels[vms.LabelInstallation] == "" {
					t.Errorf("the delete = %+v", last)
				}
			})
		}
	}
}

// attempts that end before the provider is called, by what fails them.
var unasked = map[string]func(m *making){
	"the state can't be read": func(m *making) {
		m.exec(`ALTER TABLE provider_state RENAME TO away`)
		_ = m.attempt(m.ctx)
		m.exec(`ALTER TABLE away RENAME TO provider_state`)
	},
	"the mark can't be written": func(m *making) {
		drop := m.fault("UPDATE ON "+m.table, "NEW.create_called_at IS NOT OLD.create_called_at")
		if m.marked() {
			// Another attempt's mark isn't written again, nor taken back.
			m.fake.FailNext(m.mode, madeNothing(m.mode))
		}
		_ = m.attempt(m.ctx)
		drop()
	},
	"the provider is degraded": func(m *making) {
		m.recovers(providers.ModeRegions)
		m.degrade()
		if _, held := jobs.IsHold(m.attempt(m.ctx)); !held {
			m.t.Error("the attempt wasn't held")
		}
		m.recovers(providers.ModeRegions)
	},
}

// What a job never got to ask the provider for isn't kept as lost, and the
// provider isn't asked when the mark can't be written. A snapshot goes the
// restore's way.
func TestUnaskedMakesNothing(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{vms.KindCreate, vms.KindVolumeRestore} {
		for how, fails := range unasked {
			t.Run(kind+" "+how, func(t *testing.T) {
				t.Parallel()
				m := newMaking(t, kind)
				before := m.calls()
				fails(m)
				if n := m.calls() - before; n != 0 {
					t.Fatalf("the provider was asked %d times", n)
				}
				if m.marked() {
					t.Error("it is marked as asked for")
				}
				if state := m.end(); state != "" {
					t.Errorf("it is kept as %s", state)
				}
			})
		}
	}
}

// What an earlier attempt may have had the provider make is kept as lost,
// however later attempts fail. As with a killed server, the earlier
// attempt's call never returns to the job.
func TestMarkOutlivesLaterFailures(t *testing.T) {
	t.Parallel()
	killed := errors.New("killed")
	later := map[string]func(m *making){
		"made nothing": func(m *making) {
			m.fake.FailNext(m.mode, madeNothing(m.mode))
			_ = m.attempt(m.ctx)
		},
	}
	for how, fails := range unasked {
		later[how] = fails
	}
	for _, kind := range makings {
		for then, fails := range later {
			if kind != vms.KindVolumeRestore && then != "made nothing" {
				continue // One that isn't asked ends the same for each.
			}
			t.Run(kind+" "+then, func(t *testing.T) {
				t.Parallel()
				m := newMaking(t, kind)
				m.answers(func(providers.Response, error) (providers.Response, error) { panic(killed) })
				func() {
					defer func() {
						if r := recover(); r != killed {
							t.Fatalf("recovered %v", r)
						}
					}()
					_ = m.attempt(m.ctx)
				}()
				m.provider.after = nil
				if !m.marked() {
					t.Fatal("it isn't marked after the first attempt")
				}
				fails(m)
				if !m.marked() {
					t.Error("the later attempt took the mark back")
				}
				if state := m.end(); state != "lost" {
					t.Errorf("it is kept as %q, want lost", state)
				}
			})
		}
	}
}

// What the provider made is kept as lost when the row couldn't be completed.
func TestMadeButNotRecorded(t *testing.T) {
	t.Parallel()
	for _, kind := range makings {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			m := newMaking(t, kind)
			before := m.calls()
			drop := m.fault("UPDATE ON "+m.table, "NEW.state IN ('available', 'attached')")
			if err := m.attempt(m.ctx); !strings.Contains(err.Error(), "injected") || m.calls() != before+1 {
				t.Errorf("the attempt: %d calls, %v", m.calls()-before, err)
			}
			drop()
			if state := m.end(); state != "lost" {
				t.Errorf("it is kept as %q, want lost", state)
			}
		})
	}
}

// A last attempt that fails leaves alone what was completed meanwhile.
func TestFailureKeepsWhatWasCompleted(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{vms.KindSnapshotCreate, vms.KindVolumeRestore} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			m := newMaking(t, kind)
			m.answers(func(providers.Response, error) (providers.Response, error) {
				m.exec(`UPDATE `+m.table+` SET state = 'available' WHERE id = ?`, m.id)
				return providers.Response{}, timedOut(m.mode)
			})
			m.job.Attempts = 3
			if err := m.svc.RunJob(m.ctx, m.job); err != nil {
				t.Error(err)
			}
			if n := m.count(`SELECT count(*) FROM `+m.table+` WHERE id = ? AND state = 'available'`, m.id); n != 1 {
				t.Error("it isn't available any more")
			}
		})
	}
}

// A probing create leaves nothing when its provider says that it made
// nothing, and a lost volume when it made one and then failed. The job
// waits again either way.
func TestProbeKeepsWhatMayExist(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]int{"made nothing": 0, "made it and failed": 1} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newAltered()
			e := newEnvWith(t, p)
			e.fake = p.Fake
			e.probeByCreate()
			v, job := e.create(vms.CreateRequest{Queue: true})
			e.wantHeld(job)
			e.svc.Probe(e.ctx, "fake")
			e.fake.FailNext(providers.ModeList, unsupported)
			made := false
			if want == 0 {
				e.fake.FailNext(providers.ModeVolumeCreate, madeNothing(providers.ModeVolumeCreate))
			} else {
				p.after = func(req providers.Request, resp providers.Response, err error) (providers.Response, error) {
					if req.Mode != providers.ModeVolumeCreate || err != nil {
						return resp, err
					}
					made = true
					return providers.Response{}, &providers.Error{Provider: "fake", Mode: req.Mode, Kind: providers.KindExit, ExitCode: 1,
						Err: errors.New("exited with status 1")}
				}
			}
			e.wantHeld(job)
			p.after = nil
			if got := e.modes(); got[len(got)-1] != providers.ModeVolumeCreate || made != (want == 1) {
				t.Fatalf("the probe called %v, made %v", got, made)
			}
			e.recovers(providers.ModeRegions)
			e.terminated(v.ID)
			all, lost := e.count(`SELECT count(*) FROM volumes`), e.count(`SELECT count(*) FROM volumes WHERE state = 'lost'`)
			if all != want || lost != want {
				t.Errorf("%d volumes left, %d lost, want %d", all, lost, want)
			}
		})
	}
}

// The provider isn't asked for a row that is gone or completed, and its
// mark stays as it was.
func TestOnlyWhatIsBeingMadeIsAsked(t *testing.T) {
	t.Parallel()
	rows := map[string]struct {
		change string
		marked bool
	}{
		"completed":                  {`UPDATE %s SET state = 'available', create_called_at = NULL WHERE id = ?`, false},
		"completed, asked before it": {`UPDATE %s SET state = 'available', create_called_at = '2027-01-01' WHERE id = ?`, true},
		"gone":                       {`DELETE FROM %s WHERE id = ?`, false},
	}
	for _, kind := range []string{vms.KindSnapshotCreate, vms.KindVolumeRestore} {
		for name, row := range rows {
			t.Run(kind+" "+name, func(t *testing.T) {
				t.Parallel()
				m := newMaking(t, kind)
				res, err := m.st.DB().Exec(fmt.Sprintf(row.change, m.table), m.id)
				if err != nil {
					t.Fatal(err)
				}
				if n, err := res.RowsAffected(); n != 1 || err != nil {
					t.Fatalf("%d rows changed, %v", n, err)
				}
				asked := false
				err = m.svc.CallMarked(m.ctx, m.table, m.id, func() { asked = true })
				if asked || m.marked() != row.marked || err == nil || !strings.Contains(err.Error(), "is no longer being made") {
					t.Errorf("asked %v, marked %v, %v", asked, m.marked(), err)
				}
			})
		}
	}
}

// A mark that can't be taken back stays, so what wasn't made is kept as
// lost rather than what was made forgotten.
func TestMarkThatCantBeTakenBack(t *testing.T) {
	t.Parallel()
	m := newMaking(t, vms.KindVolumeRestore)
	m.fake.FailNext(m.mode, madeNothing(m.mode))
	drop := m.fault("UPDATE ON volumes", "NEW.create_called_at IS NULL")
	_ = m.attempt(m.ctx)
	drop()
	if !m.marked() {
		t.Error("it isn't marked")
	}
	if state := m.end(); state != "lost" {
		t.Errorf("it is kept as %q, want lost", state)
	}
}
