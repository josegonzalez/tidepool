package vms_test

import (
	"slices"
	"testing"

	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestSharingAllowed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, _ := e.create(vms.CreateRequest{})
	closed := e.template("closed", `{"provider": "fake", "image": "py", "sharing": false}`)
	b, _ := e.create(vms.CreateRequest{Template: "closed"})
	for v, want := range map[*vms.VM]bool{&a: true, &b: false} {
		if ok, err := e.svc.SharingAllowed(t.Context(), *v); err != nil || ok != want {
			t.Errorf("%s: %v, %v", v.TemplateName, ok, err)
		}
	}
	got, err := e.svc.SharingAllowedIDs(t.Context(), []string{a.ID, b.ID, "nope"})
	if err != nil || len(got) != 2 || !got[a.ID] || got[b.ID] {
		t.Errorf("allowed = %v, %v", got, err)
	}
	if got, err := e.svc.SharingAllowedIDs(t.Context(), nil); err != nil || len(got) != 0 {
		t.Errorf("no ids = %v, %v", got, err)
	}
	// It is read from the template's current version.
	e.publish(closed.ID, `{"provider": "fake", "image": "py"}`)
	if ok, err := e.svc.SharingAllowed(t.Context(), b); err != nil || !ok {
		t.Errorf("after the template turned it on: %v, %v", ok, err)
	}
	// A server whose template is gone can't be shared.
	gone := b
	gone.TemplateID = "nope"
	if ok, err := e.svc.SharingAllowed(t.Context(), gone); err != nil || ok {
		t.Errorf("a template that is gone: %v, %v", ok, err)
	}
	// What can't be read fails.
	e.exec(`ALTER TABLE templates RENAME TO broken_templates`)
	if _, err := e.svc.SharingAllowedIDs(t.Context(), []string{a.ID}); err == nil {
		t.Error("unreadable templates were read")
	}
	e.exec(`ALTER TABLE vms RENAME TO broken_vms`)
	if _, err := e.svc.SharingAllowedIDs(t.Context(), []string{a.ID}); err == nil {
		t.Error("unreadable servers were read")
	}
}

// A user's list holds their own servers and those shared with them.
func TestListWithShared(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	mine, _ := e.create(vms.CreateRequest{})
	other, _ := e.create(vms.CreateRequest{})
	third, _ := e.create(vms.CreateRequest{})
	e.exec(`UPDATE vms SET owner_id = ? WHERE id IN (?, ?)`, vmstest.Bob, other.ID, third.ID)
	ids := func(f vms.Filter) []string {
		t.Helper()
		list, err := e.svc.List(t.Context(), f)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, v := range list {
			out = append(out, v.ID)
		}
		return out
	}
	if got := ids(vms.Filter{OwnerID: vmstest.Ada, SharedIDs: []string{other.ID}}); !slices.Equal(got, []string{other.ID, mine.ID}) {
		t.Errorf("with one shared = %v", got)
	}
	if got := ids(vms.Filter{OwnerID: vmstest.Ada, SharedIDs: []string{other.ID, third.ID}, Name: third.Name}); !slices.Equal(got, []string{third.ID}) {
		t.Errorf("by name = %v", got)
	}
	// Without an owner the shared ids narrow nothing.
	if got := ids(vms.Filter{SharedIDs: []string{other.ID}}); len(got) != 3 {
		t.Errorf("without an owner = %v", got)
	}
}
