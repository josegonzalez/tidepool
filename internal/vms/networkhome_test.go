package vms_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// networkSpec is a template spec with a network home; unreachable is
// its home_network.unreachable.
func networkSpec(unreachable string) string {
	return `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "home": {"mode": "network"},
		"home_network": {"mount_script": "#!/bin/sh\nmount it\n", "unmount_script": "#!/bin/sh\numount it\n",
		"unreachable": "` + unreachable + `", "credentials": ["keytab", "realm"]}}`
}

// networkServer makes a running server of a network home template.
func (e *env) networkServer(unreachable string) vms.VM {
	e.t.Helper()
	e.template("net", networkSpec(unreachable))
	v, job := e.create(vms.CreateRequest{Template: "net"})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		e.t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateRunning)
	return v
}

func (e *env) homeMode(id string) string {
	e.t.Helper()
	h, err := e.svc.HomeOf(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return h.Mode
}

func TestNetworkHomePlan(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.template("net", networkSpec("local"))
	v, job := e.create(vms.CreateRequest{Template: "net"})
	if got := e.homeMode(v.ID); got != vms.HomeNetwork {
		t.Errorf("home mode before the job = %q", got)
	}
	e.runOK(job)
	// The owner's credentials the template names are in the plan: the
	// ones set, and never another user's.
	if err := e.HomeCreds.Set(e.ctx, vmstest.Ada, "keytab", []byte{0, 1, 2}); err != nil {
		t.Fatal(err)
	}
	if err := e.HomeCreds.Set(e.ctx, vmstest.Bob, "realm", []byte("BOB")); err != nil {
		t.Fatal(err)
	}
	p := e.plan(v.ID)
	if strings.Join(p.Steps, ",") != "sshd,network_mount,account" {
		t.Errorf("steps = %v", p.Steps)
	}
	want := vms.NetworkHomePlan{Home: "/home/ada", MountScript: "#!/bin/sh\nmount it\n", UnmountScript: "#!/bin/sh\numount it\n", Local: true,
		Credentials: []string{"keytab", "realm"}, Values: map[string][]byte{"keytab": {0, 1, 2}}, Mode: vms.HomeNetwork}
	if p.NetworkHome == nil || !reflect.DeepEqual(*p.NetworkHome, want) {
		t.Errorf("network home = %+v", p.NetworkHome)
	}
	// The provider has no volumes; the network home stays.
	if got := e.homeMode(v.ID); got != vms.HomeNetwork {
		t.Errorf("home mode = %q", got)
	}
	if log := e.eventLog(v.ID); !strings.Contains(log, "a home that isn't a network home") {
		t.Errorf("events = %s", log)
	}
	// Any other home has no network_mount step.
	if p := e.plan(e.bootstrapping().ID); p.NetworkHome != nil || strings.Contains(strings.Join(p.Steps, ","), vms.StepNetworkMount) {
		t.Errorf("plan = %+v", p)
	}
	// A provider that has said it has no volumes plans none, with the
	// network home.
	e.template("net-fail", networkSpec("fail"))
	w, job := e.create(vms.CreateRequest{Template: "net-fail"})
	e.runOK(job)
	if got := e.homeMode(w.ID); got != vms.HomeNetwork {
		t.Errorf("home mode = %q", got)
	}
	if p := e.plan(w.ID); p.NetworkHome == nil || p.NetworkHome.Local {
		t.Errorf("network home = %+v", p.NetworkHome)
	}
}

func TestNetworkHomeNotCountedAsStorage(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	e.template("net", networkSpec("fail"))
	v, job := e.create(vms.CreateRequest{Template: "net"})
	e.runOK(job)
	vols := e.volumesOf(v.ID)
	if _, ok := vols[vms.VolumeHome]; ok || len(vols) != 1 {
		t.Errorf("volumes = %+v", vols)
	}
	if got := e.homeMode(v.ID); got != vms.HomeNetwork {
		t.Errorf("home mode = %q", got)
	}
	if p := e.plan(v.ID); len(p.Volumes) != 1 || p.Volumes[0].Kind != vms.VolumeData || p.NetworkHome == nil {
		t.Errorf("plan = %+v", p)
	}
	st, err := e.Quotas.Status(e.ctx, vmstest.Ada)
	if err != nil || st.Usage.StorageBytes != 50<<30 {
		t.Errorf("storage = %d, %v", st.Usage.StorageBytes, err)
	}
}

func TestReportNetworkHome(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var mu sync.Mutex
	var notices []string
	e.svc.OnHomeNotice(func(_ context.Context, id, msg string) {
		mu.Lock()
		defer mu.Unlock()
		notices = append(notices, id+": "+msg)
	})
	e.template("net", networkSpec("local"))
	v, job := e.create(vms.CreateRequest{Template: "net"})
	e.runOK(job)
	run := e.plan(v.ID).Run
	report := func(r vms.StepReport) error {
		r.Run = run
		return e.svc.ReportStep(t.Context(), v.ID, r)
	}
	// A home only goes with a network_mount step's success.
	for _, r := range []vms.StepReport{
		{Step: vms.StepSSHD, Status: vms.StatusSucceeded, Home: vms.HomeNetwork},
		{Step: vms.StepNetworkMount, Status: vms.StatusFailed, Home: vms.HomeLocal},
		{Step: vms.StepNetworkMount, Status: vms.StatusSucceeded, Home: "volume"},
	} {
		if err := report(r); !errors.Is(err, vms.ErrBadReport) {
			t.Errorf("%+v = %v", r, err)
		}
	}
	if err := report(vms.StepReport{Step: vms.StepNetworkMount, Status: vms.StatusSucceeded, Home: vms.HomeNetwork}); err != nil {
		t.Fatal(err)
	}
	if got := e.homeMode(v.ID); got != vms.HomeNetwork || e.svc.HomeNotice(t.Context(), v.ID) != "" || len(notices) != 0 {
		t.Errorf("home = %q, notices %v", got, notices)
	}
	// A temporary home is said once, and in every new session.
	for range 2 {
		if err := report(vms.StepReport{Step: vms.StepNetworkMount, Status: vms.StatusSucceeded, Home: vms.HomeLocal}); err != nil {
			t.Fatal(err)
		}
	}
	if got := e.homeMode(v.ID); got != vms.HomeLocal {
		t.Errorf("home mode = %q", got)
	}
	if got := e.svc.HomeNotice(t.Context(), v.ID); got != vms.LocalHomeMessage {
		t.Errorf("notice = %q", got)
	}
	mu.Lock()
	if len(notices) != 1 || notices[0] != v.ID+": "+vms.LocalHomeMessage {
		t.Errorf("notices = %v", notices)
	}
	mu.Unlock()
	if n := strings.Count(e.eventLog(v.ID), "a temporary home on the server's own disk"); n != 1 {
		t.Errorf("the log says so %d times", n)
	}
	// The network home mounted again ends it.
	if err := report(vms.StepReport{Step: vms.StepNetworkMount, Status: vms.StatusSucceeded, Home: vms.HomeNetwork}); err != nil {
		t.Fatal(err)
	}
	if got := e.homeMode(v.ID); got != vms.HomeNetwork || e.svc.HomeNotice(t.Context(), v.ID) != "" {
		t.Errorf("home mode = %q", got)
	}
	if log := e.eventLog(v.ID); !strings.Contains(log, "the network home is mounted again") {
		t.Errorf("events = %s", log)
	}
	if got := e.svc.HomeNotice(t.Context(), "nope"); got != "" {
		t.Errorf("unknown server's notice = %q", got)
	}
}

func TestStopUnmountsNetworkHome(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		fn   func(context.Context, string) (string, error)
		want string
	}{
		{"output", func(context.Context, string) (string, error) { return "unmounted /home/ada", nil },
			"the network home is unmounted:\nunmounted /home/ada"},
		{"quiet", func(context.Context, string) (string, error) { return "", nil }, "home the network home is unmounted"},
		{"failed", func(context.Context, string) (string, error) { return "", errors.New("busy") },
			"unmounting the network home failed; going on: busy"},
		{"no agent", nil, "the agent isn't connected, so the network home wasn't unmounted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			v := e.networkServer("fail")
			if err := e.HomeCreds.Set(e.ctx, vmstest.Ada, "keytab", []byte("k")); err != nil {
				t.Fatal(err)
			}
			var asked string
			var req vms.UnmountRequest
			if tc.fn != nil {
				e.SetUnmount(func(ctx context.Context, id string, r vms.UnmountRequest) (string, error) {
					asked, req = id, r
					return tc.fn(ctx, id)
				})
			}
			_, job, err := e.svc.Stop(e.ctx, v.ID)
			if err != nil {
				t.Fatal(err)
			}
			e.runOK(job)
			e.wantState(v.ID, vms.StateStopped)
			if log := e.eventLog(v.ID); !strings.Contains(log, tc.want) {
				t.Errorf("events = %s", log)
			}
			if tc.fn != nil && asked != v.ID {
				t.Errorf("asked %q", asked)
			}
			// The request carries what an agent that restarted needs.
			if tc.fn != nil && (req.Account.Login != "ada" || req.Account.UID == 0 || req.Home == nil ||
				req.Home.UnmountScript != "#!/bin/sh\numount it\n" || string(req.Home.Values["keytab"]) != "k" ||
				req.Home.Mode != vms.HomeNetwork) {
				t.Errorf("request = %+v, home %+v", req, req.Home)
			}
		})
	}
}

func TestStopOtherHomeDoesNotUnmount(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.bootstrapping()
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	e.SetUnmount(func(context.Context, string, vms.UnmountRequest) (string, error) {
		t.Error("unmount asked for a home that isn't a network home")
		return "", nil
	})
	_, job, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	if log := e.eventLog(v.ID); strings.Contains(log, "unmount") {
		t.Errorf("events = %s", log)
	}
}

func TestTerminateHoldsAgentForUnmount(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.networkServer("local")
	held := e.liveCerts(v.ID)
	if len(held) == 0 {
		t.Fatal("no agent certificate")
	}
	var live []string
	e.SetUnmount(func(context.Context, string, vms.UnmountRequest) (string, error) {
		live = e.liveCerts(v.ID)
		return "", nil
	})
	_, job, err := e.svc.Terminate(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	// The agent keeps its certificate for the unmount, and gets no plan.
	if got := e.liveCerts(v.ID); len(got) != len(held) {
		t.Errorf("live certificates = %v", got)
	}
	if _, err := e.svc.Plan(t.Context(), v.ID, held[0]); err == nil {
		t.Error("a terminating server's agent got a plan")
	}
	e.runOK(job)
	if len(live) != len(held) {
		t.Errorf("certificates at the unmount = %v", live)
	}
	if got := e.liveCerts(v.ID); len(got) != 0 {
		t.Errorf("live certificates after the job = %v", got)
	}
	e.wantState(v.ID, vms.StateTerminated)
	// The timer finds them revoked already.
	e.clock.Advance(vms.UnmountTimeout)
}

func TestTerminateHoldEndsWithoutTheJob(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.networkServer("fail")
	if _, _, err := e.svc.Terminate(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(vms.UnmountTimeout - time.Second)
	if len(e.liveCerts(v.ID)) == 0 {
		t.Fatal("revoked before the hold ended")
	}
	e.clock.Advance(time.Second)
	if got := e.liveCerts(v.ID); len(got) != 0 {
		t.Errorf("live certificates = %v", got)
	}
}

func TestTerminateUnmountWithinTheHold(t *testing.T) {
	t.Parallel()
	// A job that runs late gets what is left of the hold: here almost
	// nothing, so the unmount runs out of time.
	e := newEnv(t)
	v := e.networkServer("fail")
	e.SetUnmount(func(ctx context.Context, _ string, _ vms.UnmountRequest) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	})
	_, job, err := e.svc.Terminate(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(vms.UnmountTimeout - time.Millisecond)
	e.runOK(job)
	if log := e.eventLog(v.ID); !strings.Contains(log, "unmounting the network home ran out of time") {
		t.Errorf("events = %s", log)
	}

	// Past the hold the job doesn't ask at all.
	e2 := newEnv(t)
	w := e2.networkServer("fail")
	e2.SetUnmount(func(context.Context, string, vms.UnmountRequest) (string, error) {
		t.Error("asked past the hold")
		return "", nil
	})
	_, job, err = e2.svc.Terminate(e2.ctx, w.ID)
	if err != nil {
		t.Fatal(err)
	}
	e2.clock.Advance(vms.UnmountTimeout)
	e2.runOK(job)
	e2.wantState(w.ID, vms.StateTerminated)
	if log := e2.eventLog(w.ID); strings.Contains(log, "unmount") {
		t.Errorf("events = %s", log)
	}
}

// reportHome reports the server's home as its agent does once its
// tunnel opened.
func (e *env) reportHome(id, home, detail string) error {
	e.t.Helper()
	tun := new(int)
	e.svc.HomeTunnelOpened(id, tun)
	return e.svc.ReportHome(e.t.Context(), id, vms.HomeReport{Home: home, Detail: detail, Tunnel: tun})
}

func TestReportHome(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var mu sync.Mutex
	var notices []string
	e.svc.OnHomeNotice(func(_ context.Context, id, msg string) {
		mu.Lock()
		defer mu.Unlock()
		notices = append(notices, msg)
	})
	v := e.networkServer("fail")
	ctx := t.Context()
	if err := e.reportHome(v.ID, "volume", ""); !errors.Is(err, vms.ErrBadReport) {
		t.Errorf("unknown home = %v", err)
	}
	// Under unreachable fail, a mount that failed after a reboot leaves
	// the server without its home, said in every session.
	if err := e.reportHome(v.ID, vms.HomeUnmounted, "the mount script failed: no route"); err != nil {
		t.Fatal(err)
	}
	if got := e.homeMode(v.ID); got != vms.HomeUnmounted || e.svc.HomeNotice(ctx, v.ID) != vms.UnmountedHomeMessage {
		t.Errorf("home = %q", got)
	}
	if p := e.plan(v.ID); p.NetworkHome == nil || p.NetworkHome.Mode != vms.HomeUnmounted || len(p.Steps) != 0 {
		t.Errorf("plan = %+v", p)
	}
	if log := e.eventLog(v.ID); !strings.Contains(log, "a stop and start tries again:\nthe mount script failed: no route") {
		t.Errorf("events = %s", log)
	}
	// Mounted again: the warning ends; a report of the same home writes
	// nothing.
	for range 2 {
		if err := e.reportHome(v.ID, vms.HomeNetwork, ""); err != nil {
			t.Fatal(err)
		}
	}
	if got := e.homeMode(v.ID); got != vms.HomeNetwork || e.svc.HomeNotice(ctx, v.ID) != "" {
		t.Errorf("home = %q", got)
	}
	// A second report on one tunnel, one from a tunnel a newer one
	// replaced, one from a closed tunnel and one from no tunnel are
	// dropped.
	old, cur := new(int), new(int)
	e.svc.HomeTunnelOpened(v.ID, old)
	e.svc.HomeTunnelOpened(v.ID, cur)
	for _, tun := range []any{old, nil} {
		if err := e.svc.ReportHome(ctx, v.ID, vms.HomeReport{Home: vms.HomeLocal, Tunnel: tun}); err != nil || e.homeMode(v.ID) != vms.HomeNetwork {
			t.Errorf("report from %v = %v, %q", tun, err, e.homeMode(v.ID))
		}
	}
	e.svc.HomeTunnelClosed(v.ID, old)
	e.svc.HomeTunnelClosed(v.ID, cur)
	if err := e.svc.ReportHome(ctx, v.ID, vms.HomeReport{Home: vms.HomeLocal, Tunnel: cur}); err != nil || e.homeMode(v.ID) != vms.HomeNetwork {
		t.Errorf("closed tunnel = %v, %q", err, e.homeMode(v.ID))
	}
	if err := e.reportHome(v.ID, vms.HomeLocal, ""); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(notices) != 2 || notices[0] != vms.UnmountedHomeMessage || notices[1] != vms.LocalHomeMessage {
		t.Errorf("notices = %v", notices)
	}
	mu.Unlock()
	if n := strings.Count(e.eventLog(v.ID), "the agent mounted the network home again"); n != 1 {
		t.Errorf("mounted again %d times", n)
	}
	// A server without a network home, one that isn't running, and one
	// that doesn't exist are dropped.
	other := e.bootstrapping()
	if err := e.Bootstrap(other.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.reportHome(other.ID, vms.HomeLocal, ""); err != nil || e.homeMode(other.ID) == vms.HomeLocal {
		t.Errorf("other = %v, %q", err, e.homeMode(other.ID))
	}
	if err := e.reportHome("nope", vms.HomeLocal, ""); err != nil {
		t.Errorf("unknown = %v", err)
	}
	_, job, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	if err := e.reportHome(v.ID, vms.HomeNetwork, ""); err != nil || e.homeMode(v.ID) != vms.HomeLocal {
		t.Errorf("stopped = %v, %q", err, e.homeMode(v.ID))
	}
}

// TestReportHomeLines: home reports write at most MaxHomeLines lines
// between two bootstrap runs, whatever an agent sends.
func TestReportHomeLines(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.networkServer("fail")
	detail := strings.Repeat("A", vms.MaxDetail)
	for i := range 3 * vms.MaxHomeLines {
		home := vms.HomeUnmounted
		if i%2 == 1 {
			home = vms.HomeNetwork
		}
		if err := e.reportHome(v.ID, home, detail); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(e.eventLog(v.ID), "the server restarted outside Tidepool"); n != vms.MaxHomeLines {
		t.Errorf("%d lines", n)
	}
	// Past the cap the home and its notice still follow the reports.
	if err := e.reportHome(v.ID, vms.HomeLocal, ""); err != nil || e.homeMode(v.ID) != vms.HomeLocal ||
		e.svc.HomeNotice(t.Context(), v.ID) != vms.LocalHomeMessage {
		t.Errorf("past the cap = %v, %q", err, e.homeMode(v.ID))
	}
	if n := strings.Count(e.eventLog(v.ID), "the server restarted outside Tidepool"); n != vms.MaxHomeLines {
		t.Errorf("%d lines past the cap", n)
	}
	// A start's run counts again.
	_, job, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	_, job, err = e.svc.Start(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.reportHome(v.ID, vms.HomeUnmounted, ""); err != nil || e.homeMode(v.ID) != vms.HomeUnmounted {
		t.Errorf("after a start = %v, %q", err, e.homeMode(v.ID))
	}
}

func TestHomeCredentialsUnreadable(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.networkServer("fail")
	asked := false
	e.SetUnmount(func(context.Context, string, vms.UnmountRequest) (string, error) {
		asked = true
		return "", nil
	})
	e.svc.SetHomeCredentials(func(context.Context, string, []string) (map[string][]byte, error) {
		return nil, errors.New("disk on fire")
	})
	// A plan without the owner's credentials isn't sent: the agent asks
	// again.
	if _, err := e.svc.Plan(t.Context(), v.ID, ""); err == nil || !strings.Contains(err.Error(), "home credentials") {
		t.Errorf("plan = %v", err)
	}
	// A stop goes on without the unmount, and says why.
	_, job, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	if log := e.eventLog(v.ID); asked || !strings.Contains(log, "the network home wasn't unmounted: its settings couldn't be read") {
		t.Errorf("asked %v, events = %s", asked, log)
	}
	// Without a reader, a plan carries no values.
	e.svc.SetHomeCredentials(nil)
	if p := e.plan(v.ID); p.NetworkHome == nil || len(p.NetworkHome.Values) != 0 || len(p.NetworkHome.Credentials) != 2 {
		t.Errorf("plan = %+v", p.NetworkHome)
	}
}
