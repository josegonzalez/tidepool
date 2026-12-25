package vms_test

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/homefiles"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

const seededSpec = `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
	"home_files": [{"path": ".bashrc", "mode": "0600", "content": "# {{ server.name }} in {{server.region}} of {{template.name}}"},
	{"path": ".gitconfig", "content": "[user]\n\tname = {{user.name}}\n\temail = {{ user.email }}\n"}]}`

func smallZip(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("bin/tool")
	_, _ = w.Write([]byte("#!/bin/sh\n"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestHomeSeedPlan(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// Nothing to seed: no step.
	if p := e.plan(e.bootstrapping().ID); slices.Contains(p.Steps, vms.StepHomeSeed) || p.HomeSeed != nil {
		t.Errorf("plan without home files = %+v", p)
	}
	e.template("seeded", seededSpec)
	v, job := e.create(vms.CreateRequest{Template: "seeded"})
	e.runOK(job)
	p := e.plan(v.ID)
	if strings.Join(p.Steps, ",") != "sshd,account,home_seed" || p.HomeSeed == nil || p.HomeSeed.OnlyIfNew {
		t.Fatalf("plan = %+v", p)
	}
	// The step's success marks the home seeded: a later run doesn't seed
	// it again.
	if err := e.svc.ReportStep(t.Context(), v.ID, vms.StepReport{Run: p.Run, Step: vms.StepHomeSeed, Status: vms.StatusSucceeded}); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM vms WHERE id = ? AND home_seeded_at IS NOT NULL`, v.ID); n != 1 {
		t.Errorf("seeded marker = %d", n)
	}
	if p := e.plan(v.ID); p.HomeSeed != nil {
		t.Errorf("plan after seeding = %+v", p)
	}

	// A user's own home file is something to seed too; a run that
	// finishes makes the home not new, seeded or not.
	if _, err := e.Homes.CreateFile(t.Context(), vmstest.Ada, homeseed.File{Path: ".profile", Content: "x"}); err != nil {
		t.Fatal(err)
	}
	w := e.bootstrapping()
	pw := e.plan(w.ID)
	if pw.HomeSeed == nil {
		t.Fatalf("plan with a user file = %+v", pw)
	}
	if err := e.svc.Bootstrapped(t.Context(), w.ID, vms.Result{Run: pw.Run, OK: true}); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM vms WHERE id = ? AND home_seeded_at IS NOT NULL`, w.ID); n != 1 {
		t.Errorf("bootstrapped marker = %d", n)
	}

	// Volume mode never runs the step.
	e.template("volumed", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"home_seed": {"mode": "volume", "user_snapshots": true}}`)
	u, job := e.create(vms.CreateRequest{Template: "volumed"})
	e.runOK(job)
	if p := e.plan(u.ID); p.HomeSeed != nil {
		t.Errorf("volume plan = %+v", p.HomeSeed)
	}
}

// TestHomeSeedPlanSync: sync mode seeds once per server, if the
// restore finds the home new.
func TestHomeSeedPlanSync(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	if _, err := e.Homes.CreateFile(t.Context(), vmstest.Ada, homeseed.File{Path: ".profile", Content: "x"}); err != nil {
		t.Fatal(err)
	}
	s := e.server()
	p := e.plan(s.ID)
	if p.HomeSeed == nil || !p.HomeSeed.OnlyIfNew || !slices.Contains(p.Steps, vms.StepHomeSeed) ||
		slices.Index(p.Steps, vms.StepHomeSeed) < slices.Index(p.Steps, vms.StepSyncRestore) {
		t.Errorf("sync plan = %+v, steps %v", p.HomeSeed, p.Steps)
	}
	// A reader's run never seeds, so it doesn't mark the server seeded:
	// its first run as the writer asks again. The writer's run does.
	if l := e.lease(s.ID, true); l.Role != vms.SyncWriter {
		t.Fatalf("lease = %+v", l)
	}
	r := e.server()
	if l := e.lease(r.ID, true); l.Role != vms.SyncReader {
		t.Fatalf("second lease = %+v", l)
	}
	for _, v := range []vms.VM{s, r} {
		run := e.plan(v.ID).Run
		if err := e.svc.ReportStep(t.Context(), v.ID, vms.StepReport{Run: run, Step: vms.StepHomeSeed, Status: vms.StatusSucceeded}); err != nil {
			t.Fatal(err)
		}
		if err := e.svc.Bootstrapped(t.Context(), v.ID, vms.Result{Run: run, OK: true}); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.count(`SELECT count(*) FROM vms WHERE id = ? AND home_seeded_at IS NOT NULL`, s.ID); n != 1 {
		t.Errorf("the writer's run didn't mark it seeded: %d", n)
	}
	if n := e.count(`SELECT count(*) FROM vms WHERE id = ? AND home_seeded_at IS NOT NULL`, r.ID); n != 0 {
		t.Errorf("a reader's run marked it seeded: %d", n)
	}
	if p := e.plan(r.ID); p.HomeSeed == nil || !p.HomeSeed.OnlyIfNew {
		t.Errorf("the reader's next plan = %+v", p.HomeSeed)
	}
}

// TestHomeSeedNetworkLocalFallback: a network home's run seeds only if
// the agent finds the home new, and a run that got a temporary local
// home never marks the network home seeded, so the run that mounts it
// later still gets the step.
func TestHomeSeedNetworkLocalFallback(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if _, err := e.Homes.CreateFile(t.Context(), vmstest.Ada, homeseed.File{Path: ".profile", Content: "x"}); err != nil {
		t.Fatal(err)
	}
	e.template("net", networkSpec("local"))
	v, job := e.create(vms.CreateRequest{Template: "net"})
	e.runOK(job)
	seeded := func() int {
		return e.count(`SELECT count(*) FROM vms WHERE id = ? AND home_seeded_at IS NOT NULL`, v.ID)
	}
	run := func(home string) {
		t.Helper()
		p, err := e.svc.Plan(t.Context(), v.ID, e.AgentSerial(v.ID))
		if err != nil {
			t.Fatal(err)
		}
		mount, seed := slices.Index(p.Steps, vms.StepNetworkMount), slices.Index(p.Steps, vms.StepHomeSeed)
		if mount < 0 || seed < mount || p.HomeSeed == nil || !p.HomeSeed.OnlyIfNew {
			t.Fatalf("plan = %v, %+v", p.Steps, p.HomeSeed)
		}
		for _, r := range []vms.StepReport{{Step: vms.StepNetworkMount, Status: vms.StatusSucceeded, Home: home},
			{Step: vms.StepHomeSeed, Status: vms.StatusSucceeded}} {
			r.Run = p.Run
			if err := e.svc.ReportStep(t.Context(), v.ID, r); err != nil {
				t.Fatal(err)
			}
		}
		if err := e.svc.Bootstrapped(t.Context(), v.ID, vms.Result{Run: p.Run, OK: true}); err != nil {
			t.Fatal(err)
		}
		e.wantState(v.ID, vms.StateRunning)
	}
	run(vms.HomeLocal)
	if n := seeded(); n != 0 {
		t.Errorf("a temporary home's run marked the home seeded: %d", n)
	}
	e.stop(v.ID)
	e.start(v.ID)
	run(vms.HomeNetwork)
	if n := seeded(); n != 1 {
		t.Errorf("the network home's run didn't mark it seeded: %d", n)
	}
	if p := e.plan(v.ID); p.HomeSeed != nil {
		t.Errorf("plan after seeding = %+v", p.HomeSeed)
	}
}

// TestHomeSeedPlanVolume: a home volume is seeded until its first
// successful run.
func TestHomeSeedPlanVolume(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	if _, err := e.Homes.CreateFile(t.Context(), vmstest.Ada, homeseed.File{Path: ".profile", Content: "x"}); err != nil {
		t.Fatal(err)
	}
	v, _ := e.withData()
	home := e.volumesOf(v.ID)[vms.VolumeHome]
	if p := e.plan(v.ID); p.HomeSeed != nil {
		t.Errorf("seeded volume's plan = %+v", p.HomeSeed)
	}
	e.exec(`UPDATE volumes SET seeded_at = NULL WHERE id = ?`, home.ID)
	if p := e.plan(v.ID); p.HomeSeed == nil || p.HomeSeed.OnlyIfNew {
		t.Errorf("new volume's plan = %+v", p.HomeSeed)
	}
}

// TestHomeSeedFaults: a seed that can't be read fails, saying so.
func TestHomeSeedFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.template("seeded", seededSpec)
	v, job := e.create(vms.CreateRequest{Template: "seeded"})
	e.runOK(job)
	for _, tc := range []struct{ from, to string }{
		{"home_archives", "home_archives_away"},
		{"home_files", "home_files_away"},
		{"template_versions", "template_versions_away"},
	} {
		e.exec(`ALTER TABLE ` + tc.from + ` RENAME TO ` + tc.to)
		if _, err := e.svc.HomeSeed(t.Context(), v.ID); err == nil {
			t.Errorf("seed without %s", tc.from)
		}
		if tc.from != "template_versions" {
			if _, err := e.svc.Plan(t.Context(), v.ID, ""); err == nil {
				t.Errorf("plan without %s", tc.from)
			}
		}
		e.exec(`ALTER TABLE ` + tc.to + ` RENAME TO ` + tc.from)
	}
	e.exec(`ALTER TABLE users RENAME COLUMN email TO email_away`)
	if _, err := e.svc.HomeSeed(t.Context(), v.ID); err == nil || !strings.Contains(err.Error(), "owner") {
		t.Errorf("seed without the owner's email = %v", err)
	}
	e.exec(`ALTER TABLE users RENAME COLUMN email_away TO email`)
	e.exec(`ALTER TABLE vms RENAME TO vms_away`)
	if _, err := e.svc.HomeSeed(t.Context(), v.ID); err == nil || errors.Is(err, vms.ErrUnknown) {
		t.Errorf("seed without servers = %v", err)
	}
	if _, err := e.svc.HomeSeedArchive(t.Context(), v.ID, "a"); err == nil || errors.Is(err, vms.ErrUnknown) {
		t.Errorf("archive without servers = %v", err)
	}
	e.exec(`ALTER TABLE vms_away RENAME TO vms`)
	// A file stored before a rule refused it is left out, and one that
	// names a secret ref the template doesn't have is sent as one that
	// can't be fetched.
	e.exec(`UPDATE template_versions SET spec = json_set(spec, '$.home_files[0].mode', '9999', '$.home_files[1].secret', 'ref')
		WHERE template_id = ?`, v.TemplateID)
	if seed, err := e.svc.HomeSeed(t.Context(), v.ID); err != nil || len(seed.Files) != 1 || seed.Files[0].Secret != "ref" ||
		seed.Files[0].Content != "" || seed.Sources[0].Available || seed.Sources[0].User || len(seed.Stores) != 0 {
		t.Errorf("seed of refused files = %+v, %v", seed, err)
	}
}

func TestHomeSeedRendersTheSeed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.exec(`UPDATE users SET display_name = 'Ada Lovelace', email = 'ada@example.com' WHERE id = ?`, vmstest.Ada)
	e.template("seeded", seededSpec)
	v, job := e.create(vms.CreateRequest{Template: "seeded"})
	e.runOK(job)
	if _, err := e.Homes.CreateFile(t.Context(), vmstest.Ada, homeseed.File{Path: ".gitconfig", Mode: "0640",
		Content: "mine {{user.username}}"}); err != nil {
		t.Fatal(err)
	}
	a, err := e.Homes.AddArchive(t.Context(), vmstest.Ada, "tools.zip", bytes.NewReader(smallZip(t)))
	if err != nil {
		t.Fatal(err)
	}
	// A file stored with a setuid bit is written without it.
	e.exec(`INSERT INTO home_files (id, user_id, path, mode, content, created_at, updated_at)
		VALUES ('bad', ?, 'bad', 2541, '', ?, ?)`, vmstest.Ada, vmstest.Start, vmstest.Start)
	seed, err := e.svc.HomeSeed(t.Context(), v.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := []homeseed.File{
		{Path: ".bashrc", Mode: "0600", Content: "# " + v.Name + " in local of seeded"},
		{Path: ".gitconfig", Mode: "0644", Content: "[user]\n\tname = Ada Lovelace\n\temail = ada@example.com\n"},
		{Path: ".gitconfig", Mode: "0640", Content: "mine ada"},
		{Path: "bad", Mode: "0755"},
	}
	if !slices.Equal(seed.Files, want) {
		t.Errorf("files = %+v", seed.Files)
	}
	if len(seed.Archives) != 1 || seed.Archives[0].ID != a.ID {
		t.Errorf("archives = %+v", seed.Archives)
	}
	got, err := e.svc.HomeSeedArchive(t.Context(), v.ID, a.ID)
	var data bytes.Buffer
	if _, cerr := e.svc.CopyHomeArchive(t.Context(), got.ID, &data); err != nil || cerr != nil || got.Name != "tools.zip" ||
		!bytes.Equal(data.Bytes(), smallZip(t)) {
		t.Errorf("archive = %+v, %d bytes, %v %v", got, data.Len(), err, cerr)
	}
	if _, err := e.svc.HomeSeedArchive(t.Context(), v.ID, "nope"); !errors.Is(err, homefiles.ErrNotFound) {
		t.Errorf("missing archive = %v", err)
	}
	for _, id := range []string{"nope"} {
		if _, err := e.svc.HomeSeed(t.Context(), id); !errors.Is(err, vms.ErrUnknown) {
			t.Errorf("HomeSeed(%s) = %v", id, err)
		}
		if _, err := e.svc.HomeSeedArchive(t.Context(), id, a.ID); !errors.Is(err, vms.ErrUnknown) {
			t.Errorf("HomeSeedArchive(%s) = %v", id, err)
		}
	}
	// A template version that can't be read fails.
	e.exec(`UPDATE vms SET template_version = 99 WHERE id = ?`, v.ID)
	if _, err := e.svc.HomeSeed(t.Context(), v.ID); err == nil {
		t.Error("a missing version seeded")
	}
}

func TestApplyHome(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	// Without a tunnel the agent can't be asked.
	if _, err := e.svc.ApplyHome(t.Context(), v.ID, nil); !errors.Is(err, vms.ErrNoHomeApply) {
		t.Errorf("no tunnel = %v", err)
	}
	var asked []bool
	e.HomeApply = func(_ context.Context, id string, prev *homeseed.Preview) (homeseed.Result, error) {
		if id != v.ID {
			return homeseed.Result{}, errors.New("wrong server")
		}
		asked = append(asked, prev != nil)
		var r homeseed.Result
		r.Wrote(".bashrc", true)
		return r, nil
	}
	res, err := e.svc.ApplyHome(t.Context(), v.ID, nil)
	if err != nil || !slices.Equal(res.Overwritten, []string{".bashrc"}) {
		t.Errorf("preview = %+v, %v", res, err)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'home.apply'`); n != 0 {
		t.Errorf("a preview was audited %d times", n)
	}
	if _, err := e.svc.ApplyHome(e.ctx, v.ID, &homeseed.Preview{}); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'home.apply' AND target_id = ?`, v.ID); n != 1 {
		t.Errorf("apply audited %d times", n)
	}
	if !slices.Equal(asked, []bool{false, true}) {
		t.Errorf("asked = %v", asked)
	}
	// A stopped server can't take it, nor an unknown one.
	e.stop(v.ID)
	if _, err := e.svc.ApplyHome(t.Context(), v.ID, &homeseed.Preview{}); !errors.Is(err, vms.ErrNoHomeApply) {
		t.Errorf("stopped = %v", err)
	}
	if _, err := e.svc.ApplyHome(t.Context(), "nope", &homeseed.Preview{}); !errors.Is(err, vms.ErrNotFound) {
		t.Errorf("unknown = %v", err)
	}
}

// TestApplyHomeLimits: an owner has one home apply in flight, and
// MaxHomePreviews previews a minute.
func TestApplyHomeLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	started, release := make(chan struct{}), make(chan struct{})
	e.HomeApply = func(_ context.Context, _ string, prev *homeseed.Preview) (homeseed.Result, error) {
		if prev != nil && prev.OverwriteDigest == "block" {
			close(started)
			<-release
		}
		return homeseed.Result{}, nil
	}
	done := make(chan error, 1)
	go func() {
		_, err := e.svc.ApplyHome(e.ctx, v.ID, &homeseed.Preview{OverwriteDigest: "block"})
		done <- err
	}()
	<-started
	if _, err := e.svc.ApplyHome(t.Context(), v.ID, nil); !errors.Is(err, vms.ErrHomeApplyBusy) {
		t.Errorf("a second apply = %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for i := range vms.MaxHomePreviews {
		if _, err := e.svc.ApplyHome(t.Context(), v.ID, nil); err != nil {
			t.Fatalf("preview %d = %v", i, err)
		}
	}
	if _, err := e.svc.ApplyHome(t.Context(), v.ID, nil); !errors.Is(err, vms.ErrHomeApplyBusy) {
		t.Errorf("too many previews = %v", err)
	}
	// A confirmation isn't a preview.
	if _, err := e.svc.ApplyHome(e.ctx, v.ID, &homeseed.Preview{}); err != nil {
		t.Errorf("a confirmation after the previews = %v", err)
	}
	e.Clock.Advance(time.Minute)
	if _, err := e.svc.ApplyHome(t.Context(), v.ID, nil); err != nil {
		t.Errorf("a minute later = %v", err)
	}
}

// TestHomeSeedVolume: in the volume seed mode a new home volume starts
// as the template's seed snapshot, an admin's snapshot of a home in the
// provider and region (§7.9.2.1).
func TestHomeSeedVolume(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, data := e.withData()
	n := e.snapshot(e.volumesOf(v.ID)[vms.VolumeHome].ID)
	tpl := e.template("homeseed", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local", "remote"],
		"home_seed": {"mode": "volume", "snapshot": "`+n.ID+`"}}`)
	bob := vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: anyTemplate}
	var inv *vms.InvalidError
	// Another region is refused, naming the snapshot's.
	if _, _, err := e.svc.Create(e.ctx, bob, vms.CreateRequest{Template: tpl.ID, Region: "remote"}); !errors.As(err, &inv) ||
		inv.Field != "template" || !strings.Contains(inv.Problem, "home seed snapshot") {
		t.Errorf("other region = %v", err)
	}
	// A data volume's snapshot isn't a home's.
	d := e.snapshot(data.ID)
	dtpl := e.template("dataseed", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local"],
		"home_seed": {"mode": "volume", "snapshot": "`+d.ID+`"}}`)
	if _, _, err := e.svc.Create(e.ctx, bob, vms.CreateRequest{Template: dtpl.ID}); !errors.As(err, &inv) ||
		!strings.Contains(inv.Problem, "not a home") {
		t.Errorf("data seed = %v", err)
	}
	// A seed that isn't an admin's is refused.
	e.exec(`UPDATE users SET role = 'developer' WHERE id = ?`, vmstest.Ada)
	if _, _, err := e.svc.Create(e.ctx, bob, vms.CreateRequest{Template: tpl.ID}); !errors.As(err, &inv) ||
		!strings.Contains(inv.Problem, "home seed snapshot") {
		t.Errorf("non-admin seed = %v", err)
	}
	e.exec(`UPDATE users SET role = 'admin' WHERE id = ?`, vmstest.Ada)

	bv, job, err := e.svc.Create(e.ctx, bob, vms.CreateRequest{Template: tpl.ID})
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	got := e.volumesOf(bv.ID)[vms.VolumeHome]
	if got.SourceSnapshotID != n.ID || got.OwnerID != vmstest.Bob || got.Scratch {
		t.Errorf("bob's seeded home = %+v", got)
	}
	// It holds the template's files, not its owner's: it is new still,
	// for the owner's dotfiles (§7.20.1).
	if c := e.count(`SELECT count(*) FROM volumes WHERE id = ? AND seeded_at IS NOT NULL`, got.ID); c != 0 {
		t.Error("a home made from the seed snapshot counts as seeded")
	}
	// The seed is the home's start: the files step doesn't run.
	if p := e.plan(bv.ID); p.HomeSeed != nil || slices.Contains(p.Steps, vms.StepHomeSeed) {
		t.Errorf("plan = %+v", p)
	}
}
