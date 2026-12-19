package vmsapi_test

import (
	"net/http"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestQuotasOnCreateAndStart(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.Fake.SetHourlyCents(25)
	if _, err := h.Quotas.Set(h.Ctx, quotas.SubjectUser, vmstest.Bob, quotas.ConcurrentVMs, "1", quotas.ActionWarn); err != nil {
		t.Fatal(err)
	}
	var first gen.VMAction
	h.expect("bob", http.MethodPost, "/api/vms", `{"name": "a"}`, http.StatusAccepted).JSON(t, &first)
	if first.Warnings != nil {
		t.Errorf("the first create warned: %v", *first.Warnings)
	}
	h.RunOK(jobs.Job{ID: first.JobId})
	var v gen.VM
	h.expect("bob", http.MethodGet, "/api/vms/"+first.Vm.Id, "", http.StatusOK).JSON(t, &v)
	if v.CostHourlyCents == nil || *v.CostHourlyCents != 25 {
		t.Errorf("cost_hourly_cents = %v", v.CostHourlyCents)
	}
	var second gen.VMAction
	h.expect("bob", http.MethodPost, "/api/vms", `{"name": "b"}`, http.StatusAccepted).JSON(t, &second)
	if second.Warnings == nil || len(*second.Warnings) != 1 {
		t.Fatalf("the second create's warnings = %v", second.Warnings)
	}

	if _, err := h.Quotas.Set(h.Ctx, quotas.SubjectUser, vmstest.Bob, quotas.ConcurrentVMs, "2", quotas.ActionBlock); err != nil {
		t.Fatal(err)
	}
	var e gen.Error
	h.expect("bob", http.MethodPost, "/api/vms", `{"name": "c"}`, http.StatusConflict).JSON(t, &e)
	d := e.Error.Details
	if e.Error.Code != "quota_exceeded" || d == nil || (*d)["quota"] != "concurrent_vms" || (*d)["limit"] != "2" ||
		(*d)["used"] != float64(2) || (*d)["action"] != "block" {
		t.Errorf("refusal = %+v", e.Error)
	}

	// A stopped server's start is checked too.
	if err := h.Bootstrap(first.Vm.Id); err != nil {
		t.Fatal(err)
	}
	var stop gen.VMAction
	h.expect("bob", http.MethodPost, "/api/vms/"+first.Vm.Id+"/stop", "", http.StatusAccepted).JSON(t, &stop)
	h.RunOK(jobs.Job{ID: stop.JobId})
	h.expect("bob", http.MethodPost, "/api/vms", `{"name": "c"}`, http.StatusAccepted)
	var refused gen.Error
	h.expect("bob", http.MethodPost, "/api/vms/"+first.Vm.Id+"/start", "", http.StatusConflict).JSON(t, &refused)
	if refused.Error.Code != "quota_exceeded" {
		t.Errorf("start refusal = %+v", refused.Error)
	}
}
