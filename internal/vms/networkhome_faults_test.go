package vms_test

import (
	"context"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// TestReportHomeFaults: a home report that can't be recorded is an
// error, and changes nothing.
func TestReportHomeFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.networkServer("fail")
	drop := e.fault("UPDATE OF home_mode ON vms", "")
	if err := e.reportHome(v.ID, vms.HomeUnmounted, ""); err == nil {
		t.Error("recorded without updating the home")
	}
	drop()
	if got := e.homeMode(v.ID); got != vms.HomeNetwork {
		t.Errorf("home = %q", got)
	}
	if err := e.svc.AgentConnected(t.Context(), v.ID, "1.0.0"); err != nil {
		t.Fatal(err)
	}
	e.exec(`ALTER TABLE vms RENAME TO vms_away`)
	if err := e.svc.ReportHome(t.Context(), v.ID, vms.HomeReport{Home: vms.HomeUnmounted}); err == nil {
		t.Error("recorded without a vms table")
	}
	e.exec(`ALTER TABLE vms_away RENAME TO vms`)
}

// TestNetworkMountReportFaults: a network_mount step's home that can't
// be recorded fails the report; and a home mounted after a restart left
// it unmounted is recorded without a line of its own.
func TestNetworkMountReportFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.template("net", networkSpec("local"))
	v, job := e.create(vms.CreateRequest{Template: "net"})
	e.runOK(job)
	run := e.plan(v.ID).Run
	report := func(home string) error {
		return e.svc.ReportStep(t.Context(), v.ID, vms.StepReport{Run: run, Step: vms.StepNetworkMount, Status: vms.StatusSucceeded, Home: home})
	}
	drop := e.fault("UPDATE OF home_mode ON vms", "")
	if err := report(vms.HomeLocal); err == nil {
		t.Error("recorded without updating the home")
	}
	drop()
	drop = e.fault("INSERT ON vm_events", "NEW.message LIKE 'a temporary home%'")
	if err := report(vms.HomeLocal); err == nil {
		t.Error("recorded without its event")
	}
	drop()
	e.exec(`UPDATE vms SET home_mode = ? WHERE id = ?`, vms.HomeUnmounted, v.ID)
	if err := report(vms.HomeNetwork); err != nil {
		t.Fatal(err)
	}
	if got := e.homeMode(v.ID); got != vms.HomeNetwork {
		t.Errorf("home = %q", got)
	}
	if log := e.eventLog(v.ID); strings.Contains(log, "mounted again") {
		t.Errorf("events = %s", log)
	}
}

// TestUnmountWithoutItsSettings: a stop whose template version can't be
// read goes on without the unmount, and one whose template has no
// network home any more asks for none.
func TestUnmountWithoutItsSettings(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	asked := 0
	e.SetUnmount(func(context.Context, string, vms.UnmountRequest) (string, error) {
		asked++
		return "", nil
	})
	plain := e.running()
	v := e.networkServer("fail")
	e.exec(`ALTER TABLE template_versions RENAME TO template_versions_away`)
	_, job, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	_ = e.run(job)
	e.exec(`ALTER TABLE template_versions_away RENAME TO template_versions`)
	if log := e.eventLog(v.ID); asked != 0 || !strings.Contains(log, "the network home wasn't unmounted: its settings couldn't be read") {
		t.Errorf("asked %d times, events = %s", asked, log)
	}
	e.exec(`UPDATE vms SET home_mode = ? WHERE id = ?`, vms.HomeNetwork, plain.ID)
	_, job, err = e.svc.Stop(e.ctx, plain.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	if asked != 0 {
		t.Errorf("asked %d times", asked)
	}
}

// TestTerminatedRevokeFaults: a terminate whose revocations fail logs
// them, and the terminate job, which revokes again, fails until they
// work.
func TestTerminatedRevokeFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// A pending job that can't be cancelled, and certificates that can't
	// be revoked, are only logged by the terminate.
	pending, _ := e.create(vms.CreateRequest{})
	drop := e.fault("UPDATE ON jobs", "NEW.state = 'cancelled'")
	if _, _, err := e.svc.Terminate(e.ctx, pending.ID); err != nil {
		t.Fatal(err)
	}
	drop()
	plain := e.running()
	drop = e.fault("UPDATE ON agent_certs", "")
	_, job, err := e.svc.Terminate(e.ctx, plain.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.liveCerts(plain.ID)) == 0 {
		t.Error("the certificates were revoked")
	}
	if err := e.run(job); err == nil {
		t.Error("terminated without revoking")
	}
	drop()
	e.runOK(job)
	e.wantState(plain.ID, vms.StateTerminated)

	// A network home's held certificates that the timer can't revoke are
	// logged; the terminate job revokes them.
	net := e.networkServer("local")
	_, job, err = e.svc.Terminate(e.ctx, net.ID)
	if err != nil {
		t.Fatal(err)
	}
	drop = e.fault("UPDATE ON agent_certs", "")
	e.clock.Advance(vms.UnmountTimeout)
	drop()
	if len(e.liveCerts(net.ID)) == 0 {
		t.Error("the timer revoked them")
	}
	e.runOK(job)
	if got := e.liveCerts(net.ID); len(got) != 0 {
		t.Errorf("live certificates = %v", got)
	}
}

// TestTerminateJobLateFaults: a terminate job that fails once the
// instance is gone is tried again, and finishes.
func TestTerminateJobLateFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, event := range []string{"INSERT ON activity_events", "UPDATE OF state ON vms"} {
		v := e.running()
		_, job, err := e.svc.Terminate(e.ctx, v.ID)
		if err != nil {
			t.Fatal(err)
		}
		drop := e.fault(event, "")
		if err := e.run(job); err == nil {
			t.Errorf("%s: terminated", event)
		}
		drop()
		e.runOK(job)
		e.wantState(v.ID, vms.StateTerminated)
	}
}

// TestHomeCredentialsOverThePlansLimit: values over what a plan may
// carry, as ones set before a template named them all, aren't sent.
func TestHomeCredentialsOverThePlansLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.networkServer("fail")
	e.svc.SetHomeCredentials(func(context.Context, string, []string) (map[string][]byte, error) {
		half := make([]byte, config.MaxHomeCredentialBytes/2+1)
		return map[string][]byte{"keytab": half, "realm": half}, nil
	})
	if p := e.plan(v.ID); p.NetworkHome == nil || len(p.NetworkHome.Values) != 0 {
		t.Errorf("plan = %+v", p.NetworkHome)
	}
}
