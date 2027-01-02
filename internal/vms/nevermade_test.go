package vms_test

import (
	"context"
	"errors"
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
	table, id string
	vm        string // the server whose create makes it, if one does
	mode      providers.Mode
	job       jobs.Job
}

// makings are the three jobs that have a provider make something.
var makings = []string{vms.KindCreate, vms.KindSnapshotCreate, vms.KindVolumeRestore}

func newMaking(t *testing.T, kind string) *making {
	t.Helper()
	fake := &providertest.Fake{Name: "fake", Volumes: true, Snapshots: true}
	e := newEnvWith(t, fake)
	e.fake = fake
	m := &making{env: e}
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
