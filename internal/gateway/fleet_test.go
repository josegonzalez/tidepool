package gateway

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// fakeFleet is an in-memory Fleet and Templates that publishes its
// servers' progress and states on a real hub, as vms.Service does.
type fakeFleet struct {
	clock clock.Clock
	hub   *events.Hub

	mu   sync.Mutex
	list []vms.VM
	logs map[string][]vms.Event
	// err fails List, getErr Get, eventsErr Events, startErr Start,
	// createErr Create and usableErr Usable.
	err, getErr, eventsErr, startErr, createErr, usableErr error
	templates                                              []templates.Template
	// nextID is the id of the next server Create makes, vmID when empty.
	nextID string
	// started and created record the starts and creates.
	started []string
	created []vms.CreateRequest
	creator []vms.Creator
	lastID  int64
	// onStart runs after Start changes a server, without the lock.
	onStart func(v vms.VM)
	// raceTo, when set, makes Start find the server moved to that state.
	raceTo vms.State
	// onCreate runs after Create makes a server, without the lock.
	onCreate func(v vms.VM)
	// warnings are the quota warnings Start and Create return.
	warnings []string
}

func newFakeFleet(clk clock.Clock) *fakeFleet {
	return &fakeFleet{clock: clk, hub: events.New(events.Options{Clock: clk}), logs: map[string][]vms.Event{}}
}

func (f *fakeFleet) add(v vms.VM) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if v.UpdatedAt.IsZero() {
		v.UpdatedAt = f.clock.Now()
	}
	f.list = append(f.list, v)
}

// set changes the fake's errors, hooks and servers under its lock. A
// test sets them through set, never directly: the gateway goroutines of
// an earlier or the current connection may be reading them.
func (f *fakeFleet) set(change func(f *fakeFleet)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f)
}

func (f *fakeFleet) Hub() *events.Hub { return f.hub }

func (f *fakeFleet) List(_ context.Context, flt vms.Filter) ([]vms.VM, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	var out []vms.VM
	for _, v := range slices.Backward(f.list) {
		// The owner's, with those shared with them; IDs narrows them,
		// or lists those servers when no owner is named.
		reach := v.OwnerID == flt.OwnerID || slices.Contains(flt.SharedIDs, v.ID)
		if flt.IDs != nil {
			reach = (flt.OwnerID == "" || reach) && slices.Contains(flt.IDs, v.ID)
		}
		if reach && (flt.Name == "" || v.Name == flt.Name) && v.State != vms.StateTerminated {
			out = append(out, v)
		}
		if flt.Limit > 0 && len(out) == flt.Limit {
			break
		}
	}
	return out, nil
}

func (f *fakeFleet) Get(_ context.Context, id string) (vms.VM, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.getErr != nil {
		return vms.VM{}, f.getErr
	}
	for _, v := range f.list {
		if v.ID == id {
			return v, nil
		}
	}
	return vms.VM{}, vms.ErrNotFound
}

func (f *fakeFleet) Events(_ context.Context, id string) ([]vms.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.logs[id]), f.eventsErr
}

// setState changes a server's state, as a job or its agent does, and
// publishes it.
func (f *fakeFleet) setState(id string, s vms.State, errMsg string) {
	f.mu.Lock()
	v := f.setLocked(id, s, errMsg)
	f.mu.Unlock()
	f.hub.Publish(vms.StreamState, v)
}

func (f *fakeFleet) setLocked(id string, s vms.State, errMsg string) vms.VM {
	for i := range f.list {
		if f.list[i].ID == id {
			f.list[i].State, f.list[i].Error, f.list[i].UpdatedAt = s, errMsg, f.clock.Now()
			return f.list[i]
		}
	}
	return vms.VM{}
}

// line adds a line to a server's progress log and publishes it.
func (f *fakeFleet) line(id string, e vms.Event) {
	f.mu.Lock()
	f.lastID++
	e.ID, e.At = f.lastID, f.clock.Now()
	f.logs[id] = append(f.logs[id], e)
	f.mu.Unlock()
	f.hub.Publish(vms.StreamProgress, vms.Line{VMID: id, Event: e})
}

func (f *fakeFleet) Start(_ context.Context, id string) (vms.VM, jobs.Job, error) {
	f.mu.Lock()
	if f.startErr != nil {
		f.mu.Unlock()
		return vms.VM{}, jobs.Job{}, f.startErr
	}
	if f.raceTo != "" {
		// Another action got there first.
		f.setLocked(id, f.raceTo, "")
		f.mu.Unlock()
		return vms.VM{}, jobs.Job{}, vms.ErrState
	}
	i := slices.IndexFunc(f.list, func(v vms.VM) bool { return v.ID == id })
	if i < 0 || f.list[i].State != vms.StateStopped {
		f.mu.Unlock()
		return vms.VM{}, jobs.Job{}, vms.ErrState
	}
	f.started = append(f.started, id)
	v := f.setLocked(id, vms.StateBootstrapping, "")
	hook := f.onStart
	warnings := f.warnings
	f.mu.Unlock()
	f.hub.Publish(vms.StreamState, v)
	if hook != nil {
		hook(v)
	}
	v.Warnings = warnings
	return v, jobs.Job{ID: "job-start"}, nil
}

func (f *fakeFleet) Create(_ context.Context, c vms.Creator, req vms.CreateRequest) (vms.VM, jobs.Job, error) {
	f.mu.Lock()
	if f.createErr != nil {
		f.mu.Unlock()
		return vms.VM{}, jobs.Job{}, f.createErr
	}
	id := f.nextID
	if id == "" {
		id = vmID
	}
	name := req.Name
	if name == "" {
		name = "brave-otter"
	}
	tplName := ""
	for _, t := range f.templates {
		if t.ID == req.Template {
			tplName = t.Name
		}
	}
	v := vms.VM{ID: id, OwnerID: c.UserID, OwnerName: c.Username, Name: name, TemplateID: req.Template, TemplateName: tplName,
		Region: req.Region, State: vms.StatePending, CreatedAt: f.clock.Now(), UpdatedAt: f.clock.Now()}
	f.list = append(f.list, v)
	f.created = append(f.created, req)
	f.creator = append(f.creator, c)
	hook := f.onCreate
	f.mu.Unlock()
	f.hub.Publish(vms.StreamState, v)
	if hook != nil {
		hook(v)
	}
	return v, jobs.Job{ID: "job-create"}, nil
}

func (f fleetTemplates) Usable(_ context.Context, perms permissions.Permissions) ([]templates.Template, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.usableErr != nil {
		return nil, f.usableErr
	}
	var out []templates.Template
	for _, t := range f.templates {
		if slices.Contains(perms.Templates, permissions.Any) || slices.Contains(perms.Templates, t.ID) {
			out = append(out, t)
		}
	}
	return out, nil
}

// fleetTemplates is the fake's Templates.
type fleetTemplates struct{ *fakeFleet }

func (f fleetTemplates) Get(_ context.Context, id string) (templates.Template, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range f.templates {
		if t.ID == id {
			return t, nil
		}
	}
	return templates.Template{}, errNoTemplate
}

// template adds a template with the regions and connect.on_stopped.
func (f *fakeFleet) template(id, name, onStopped string, regions ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.templates = append(f.templates, templates.Template{ID: id, Name: name,
		Settings: config.TemplateSettings{Regions: regions, Connect: config.TemplateConnect{OnStopped: onStopped}}})
}

// recorded returns the starts and creates.
func (f *fakeFleet) recorded() ([]string, []vms.CreateRequest) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.started), slices.Clone(f.created)
}

var errNoTemplate = errors.New("no such template")
