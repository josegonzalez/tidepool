package vms_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/script"
	"github.com/josegonzalez/tidepool/internal/providers/tofu"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// fetchTofu is an OpenTofu whose fetch of a module.source copies $DIR/module,
// fails while $DIR/fail-<mode> exists, once as many as it says have worked,
// and with $DIR/hang-<mode>, a pipe, says there that it runs and waits on
// the pipe $DIR/release to be stopped. After an apply, its output fails while
// $DIR/no-output exists, and has no instance while $DIR/gone does. Its plan
// fails while $DIR/fail-plan exists, and hangs with $DIR/hang-plan as a
// fetch does. It logs the fetches, applies and destroys in $DIR/log.
const fetchTofu = `#!/bin/sh
d=%q
mode=$TIDEPOOL_PROVIDER_MODE
to=${1#-chdir=}
case "$2" in
init)
	[ -n "$TF_CLI_ARGS_init" ] || exit 0
	if read -r n 2>/dev/null <"$d/fail-$mode"; then
		if [ "$n" -eq 0 ]; then echo "$mode fetch failed" >>"$d/log"; echo "no route to host" >&2; exit 1; fi
		echo $((n - 1)) >"$d/fail-$mode"
	fi
	if [ -p "$d/hang-$mode" ]; then echo up >"$d/hang-$mode"; read -r _ <"$d/release"; exit 1; fi
	cp -R "$d/module/." "$to/" ;;
output)
	if [ -f "$d/no-output" ]; then exit 1; fi
	printf '{'
	[ -f "$d/gone" ] || printf '"instance_id":{"value":"i-1"},'
	printf '"volume_id":{"value":"v-%%s"},"snapshot_id":{"value":"s-1"}}' "$$" ;;
plan)
	if [ -f "$d/fail-plan" ]; then echo "over the quota" >&2; exit 1; fi
	if [ -p "$d/hang-plan" ]; then echo up >"$d/hang-plan"; read -r _ <"$d/release"; exit 1; fi ;;
*)
	echo "$mode" >>"$d/log" ;;
esac
`

// lateProvider is a provider made once the env's store is there.
type lateProvider struct{ providers.Provider }

type fetchRig struct {
	*env
	dir string
}

// fetchEnv is an env whose provider is an OpenTofu module.source module
// that lists modes.
func fetchEnv(t *testing.T, modes ...string) *fetchRig {
	t.Helper()
	dir := t.TempDir()
	late := &lateProvider{}
	e := newEnvWith(t, late)
	r := &fetchRig{env: e, dir: dir}
	for _, folder := range []string{"volume", "snapshot"} {
		if err := os.MkdirAll(filepath.Join(dir, "module", folder), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r.lists(modes...)
	exectest.Write(t, filepath.Join(dir, "tofu"), fmt.Sprintf(fetchTofu, dir))
	b := tofu.NewBackend(tofu.BackendOptions{Store: e.st})
	t.Cleanup(func() { _ = b.Close() })
	late.Provider = tofu.New(config.Provider{Name: "fake", Type: config.ProviderTypeOpenTofu,
		Module: config.ProviderModule{Source: "example.com/mod", Timeout: config.Duration(time.Minute)}},
		tofu.Options{RunDir: filepath.Join(dir, "runs"), CacheDir: filepath.Join(dir, "cache"), Backend: b, Store: e.st,
			OpenTofu: func() config.OpenTofu { return config.OpenTofu{Binary: filepath.Join(dir, "tofu")} }})
	return r
}

func (r *fetchRig) write(name, text string) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.dir, name), []byte(text), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *fetchRig) remove(name string) {
	r.t.Helper()
	if err := os.Remove(filepath.Join(r.dir, name)); err != nil {
		r.t.Fatal(err)
	}
}

// lists has the module's tidepool.json list modes.
func (r *fetchRig) lists(modes ...string) {
	r.t.Helper()
	b, err := json.Marshal(map[string][]string{"modes": append([]string{}, modes...)})
	if err != nil {
		r.t.Fatal(err)
	}
	r.write("module/tidepool.json", string(b))
}

// fails has the fetches of mode fail once after more have worked, until
// the returned func.
func (r *fetchRig) fails(mode providers.Mode, after int) (works func()) {
	r.t.Helper()
	r.write("fail-"+string(mode), fmt.Sprintln(after))
	return func() { _ = os.Remove(filepath.Join(r.dir, "fail-"+string(mode))) }
}

// pipe makes a pipe in the rig's folder, open both ways so that no open of
// it waits; closing it as the test ends lets a reader left go on.
func (r *fetchRig) pipe(name string) *os.File {
	r.t.Helper()
	p := filepath.Join(r.dir, name)
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		r.t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Clean(p), os.O_RDWR, 0)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = f.Close() })
	return f
}

// cutFetch runs the job until the fetch of mode runs, and then ends its
// context.
func (r *fetchRig) cutFetch(job jobs.Job, mode providers.Mode) error {
	r.t.Helper()
	return r.cut(job, string(mode), func() {})
}

// cut runs the job until what hangs runs, a mode's fetch or plan, and then
// calls during and ends the job's context.
func (r *fetchRig) cut(job jobs.Job, what string, during func()) error {
	r.t.Helper()
	r.pipe("release")
	hang := r.pipe("hang-" + what)
	defer func() { _ = os.Remove(hang.Name()) }()
	ctx, stop := context.WithCancel(r.ctx)
	defer stop()
	done, up, limit := make(chan error, 1), make(chan struct{}), clock.New().After(30*time.Second)
	go func() { done <- r.svc.RunJob(ctx, job) }()
	go func() {
		_, _ = hang.Read(make([]byte, 8))
		close(up)
	}()
	// The reader ends before the pipe is closed, whoever wrote.
	defer func() {
		_, _ = hang.WriteString("end\n")
		<-up
	}()
	select {
	case <-up:
	case err := <-done:
		r.t.Fatalf("the job ended before its fetch: %v", err)
	case <-limit:
		r.t.Fatal("the fetch never ran")
	}
	during()
	stop()
	select {
	case err := <-done:
		return err
	case <-limit:
		// The end of the test closes the pipe the fake waits on.
		r.t.Fatal("the job didn't end")
	}
	return nil
}

// log is what OpenTofu ran since the last call of it.
func (r *fetchRig) log() []string {
	r.t.Helper()
	p := filepath.Join(r.dir, "log")
	b, _ := os.ReadFile(filepath.Clean(p))
	_ = os.Remove(p)
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// learned are the provider's stored modes, as mode=supported.
func (e *env) learned() []string {
	e.t.Helper()
	rows, err := e.st.DB().Query(`SELECT mode || '=' || supported FROM provider_volume_modes ORDER BY mode`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func wantList(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s = %q, want %q", what, got, want)
	}
}

// A detach whose module can't be fetched holds the destroy, though the
// destroy's own fetch would work, and teaches nothing.
func TestTerminateWhenAFetchFails(t *testing.T) {
	t.Parallel()
	r := fetchEnv(t, "volume-create", "volume-detach")
	v, job := r.create(vms.CreateRequest{})
	r.runOK(job)
	wantList(t, "create", r.log(), "volume-create", "volume-create", "create")
	term := r.terminating(v.ID)
	works := r.fails(providers.ModeVolumeDetach, 0)
	if err := r.run(term); err == nil || !strings.Contains(err.Error(), "fake: volume-detach: exited with status 1") {
		t.Errorf("the first attempt: %v", err)
	}
	wantList(t, "first attempt", r.log(), "status", "stop", "status", "volume-detach fetch failed")
	wantList(t, "learned", r.learned(), "volume-create=1")
	if log := r.eventLog(v.ID); !strings.Contains(log, "no route to host") {
		t.Errorf("progress log = %s", log)
	}
	works()
	r.runOK(term)
	wantList(t, "second attempt", r.log(), "status", "volume-detach", "volume-detach", "destroy")
	r.wantState(v.ID, vms.StateTerminated)
}

// A create whose volumes' module can't be fetched is tried again, and then
// has its volumes, or none when the module has no volume-create.
func TestCreateWhenAFetchFails(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"fails", "is cut short", "has no volumes"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			r := fetchEnv(t, "volume-create")
			if how == "has no volumes" {
				r.lists()
			}
			v, job := r.create(vms.CreateRequest{})
			if how != "is cut short" {
				works := r.fails(providers.ModeVolumeCreate, 0)
				if err := r.run(job); err == nil || !strings.Contains(err.Error(), "fake: volume-create: exited with status 1") {
					t.Errorf("the first attempt: %v", err)
				}
				works()
				wantList(t, "first attempt", r.log(), "volume-create fetch failed")
			} else {
				if err := r.cutFetch(job, providers.ModeVolumeCreate); err == nil || !strings.Contains(err.Error(), "fake: volume-create: cancelled") {
					t.Errorf("the first attempt: %v", err)
				}
			}
			wantList(t, "learned", r.learned())
			r.runOK(job)
			if how == "has no volumes" {
				wantList(t, "second attempt", r.log(), "create")
				wantList(t, "learned", r.learned(), "volume-create=0")
				return
			}
			wantList(t, "second attempt", r.log(), "volume-create", "volume-create", "create")
			wantList(t, "learned", r.learned(), "volume-create=1")
			if got := r.volumesOf(v.ID); len(got) != 2 {
				t.Errorf("volumes = %+v", got)
			}
		})
	}
}

// A fetch that fails for the second volume leaves the first as it was made:
// the next attempt makes only the second.
func TestCreateWhenTheSecondFetchFails(t *testing.T) {
	t.Parallel()
	r := fetchEnv(t, "volume-create")
	v, job := r.create(vms.CreateRequest{})
	works := r.fails(providers.ModeVolumeCreate, 1)
	if err := r.run(job); err == nil {
		t.Error("the first attempt worked")
	}
	wantList(t, "first attempt", r.log(), "volume-create", "volume-create fetch failed")
	first := r.volumesOf(v.ID)[vms.VolumeHome].ProviderVolumeID
	works()
	r.runOK(job)
	wantList(t, "second attempt", r.log(), "volume-create", "create")
	got := r.volumesOf(v.ID)
	home, data := got[vms.VolumeHome].ProviderVolumeID, got[vms.VolumeData].ProviderVolumeID
	if len(got) != 2 || home == "" || home != first || data == "" || data == home {
		t.Errorf("volumes = %+v, the first was %q", got, first)
	}
}

// Three failed fetches in a row degrade the provider, whatever the mode;
// the probe is list, which fetches nothing, and has it recover.
func TestFailedFetchesDegrade(t *testing.T) {
	t.Parallel()
	for _, mode := range []providers.Mode{providers.ModeCreate, providers.ModeVolumeDelete} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			r := fetchEnv(t, "volume-create", "volume-delete")
			r.fails(mode, 0)
			res := "volume:1"
			if mode == providers.ModeCreate {
				res = "vm:1"
			}
			for i, want := range []providers.Health{providers.HealthHealthy, providers.HealthHealthy, providers.HealthDegraded} {
				_, err := r.Providers.Call(r.ctx, "fake", res, providers.Request{Mode: mode})
				if got := r.Providers.Health("fake"); err == nil || got != want {
					t.Errorf("call %d: %v, health = %s, want %s", i+1, err, got, want)
				}
			}
			r.svc.Probe(r.ctx, "fake")
			if got := r.Providers.Health("fake"); got != providers.HealthHealthy {
				t.Errorf("after the probe: %s", got)
			}
		})
	}
}

// A call that timed out in the fetch made nothing, so nothing is kept as
// lost.
func TestFetchTimeoutMakesNothing(t *testing.T) {
	t.Parallel()
	late := func(mode providers.Mode) error {
		return &providers.Error{Provider: "fake", Mode: mode, Kind: providers.KindTimeout, SupportUnknown: true, Err: errors.New("timed out")}
	}
	e := snapEnv(t)
	v, job := e.create(vms.CreateRequest{Name: "box"})
	e.fake.FailNext(providers.ModeVolumeCreate, late(providers.ModeVolumeCreate))
	job.Attempts = job.MaxAttempts
	if err := e.svc.RunJob(e.ctx, job); err == nil {
		t.Fatal("the create succeeded")
	}
	e.wantState(v.ID, vms.StateFailed)
	e.exec(`UPDATE jobs SET state = 'failed' WHERE id = ?`, job.ID)
	e.runOK(e.jobsOf(v.ID, vms.KindCleanup)[0])
	if n := e.count(`SELECT count(*) FROM volumes`); n != 0 {
		t.Errorf("%d volumes left", n)
	}
	_, data := e.withData()
	e.fake.FailNext(providers.ModeSnapshotCreate, late(providers.ModeSnapshotCreate))
	if _, err := e.svc.TakeSnapshot(e.ctx, data.ID); err != nil {
		t.Fatal(err)
	}
	e.runKindAll(vms.KindSnapshotCreate, 1)
	if n := e.count(`SELECT count(*) FROM snapshots`); n != 0 {
		t.Errorf("%d snapshots left", n)
	}
}

// timedOut is a call that ran out of time in the provider.
// madeNothing is a failure whose provider says that it made nothing.
func madeNothing(mode providers.Mode) error {
	return &providers.Error{Provider: "fake", Mode: mode, Kind: providers.KindExit, ExitCode: script.ExitNothingMade, Untouched: true,
		Err: errors.New("quota exceeded")}
}

func timedOut(mode providers.Mode) error {
	return &providers.Error{Provider: "fake", Mode: mode, Kind: providers.KindTimeout, Err: errors.New("timed out")}
}

// wantHeld runs the job, which has to wait for its provider.
func (e *env) wantHeld(job jobs.Job) {
	e.t.Helper()
	if _, held := jobs.IsHold(e.run(job)); !held {
		e.t.Fatalf("the %s wasn't held", job.Kind)
	}
}

// A volume the provider wasn't asked for, as it was degraded, isn't kept as
// lost. One an earlier attempt, or a probe, asked for without an answer is.
func TestHeldVolumeCreate(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		run  func(e *env) vms.VM
		lost int
	}{
		"refused": {run: func(e *env) vms.VM {
			v, claim := e.claimed()
			e.degrade()
			e.wantHeld(claim)
			return v
		}},
		"timed out, then refused": {run: func(e *env) vms.VM {
			v, claim := e.claimed()
			e.fake.FailNext(providers.ModeVolumeCreate, timedOut(providers.ModeVolumeCreate))
			if err := e.run(claim); err == nil {
				e.t.Fatal("the claim worked")
			}
			// Healthy again, so that degrade's failures are all used.
			e.recovers(providers.ModeRegions)
			e.degrade()
			e.wantHeld(claim)
			return v
		}, lost: 1},
		"a probe that timed out": {run: func(e *env) vms.VM {
			e.probeByCreate()
			v, job := e.create(vms.CreateRequest{Queue: true})
			e.wantHeld(job)
			e.svc.Probe(e.ctx, "fake")
			// Its retry's list isn't supported, so its volume is the call.
			e.fake.FailNext(providers.ModeList, unsupported)
			e.fake.FailNext(providers.ModeVolumeCreate, timedOut(providers.ModeVolumeCreate))
			e.wantHeld(job)
			return v
		}, lost: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := volEnv(t, false)
			v := c.run(e)
			e.recovers(providers.ModeRegions)
			e.terminated(v.ID)
			if all, lost := e.count(`SELECT count(*) FROM volumes`), e.count(`SELECT count(*) FROM volumes WHERE state = 'lost'`); all != c.lost || lost != c.lost {
				t.Errorf("%d volumes, %d lost, want %d", all, lost, c.lost)
			}
		})
	}
}

// recovers has the provider answer mode, which makes it healthy.
func (e *env) recovers(mode providers.Mode) {
	e.t.Helper()
	if _, err := e.Providers.Call(providers.WithProbe(e.ctx), "fake", "", providers.Request{Mode: mode}); err != nil {
		e.t.Fatal(err)
	}
}

// claimed claims a pool server, and returns it with its claim job.
func (e *env) claimed() (vms.VM, jobs.Job) {
	e.t.Helper()
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	e.fill(tpl.ID)
	e.beatPool(tpl.ID)
	v, job, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm", Name: "quick"})
	if err != nil || v.Pool != vms.PoolClaimed {
		e.t.Fatalf("claim %+v, %v", v, err)
	}
	return v, job
}

// A restore the provider wasn't asked for, as it was degraded, is dropped
// once its job is cancelled.
func TestHeldRestore(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	_, data := e.withData()
	n := e.snapshot(data.ID)
	vol, err := e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Name: "copy"})
	if err != nil {
		t.Fatal(err)
	}
	job := e.pending(vms.KindVolumeRestore)[0]
	e.degrade()
	e.wantHeld(job)
	if err := e.queue.Cancel(e.ctx, job.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := e.svc.Sweep(e.ctx); err != nil || n != 1 {
		t.Fatalf("sweep = %d, %v", n, err)
	}
	if got, err := e.svc.GetVolume(e.ctx, vol.ID); !errors.Is(err, vms.ErrVolumeNotFound) {
		t.Errorf("volume = %+v, %v", got, err)
	}
}

// A snapshot whose third attempt was cut short by a killed server runs
// again, and then ends, so that it and its volume can be deleted.
func TestSnapshotAfterAKilledLastAttempt(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, data := e.withData()
	e.terminated(v.ID)
	if _, err := e.svc.TakeSnapshot(e.ctx, data.ID); err != nil {
		t.Fatal(err)
	}
	job := e.pending(vms.KindSnapshotCreate)[0]
	if job.MaxAttempts != 0 {
		t.Errorf("the queue gives up after %d attempts", job.MaxAttempts)
	}
	job.Attempts = 4
	e.fake.FailNext(providers.ModeSnapshotCreate, errors.New("no route to host"))
	if err := e.svc.RunJob(e.ctx, job); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM snapshots WHERE state = 'lost'`); n != 1 {
		t.Errorf("%d lost snapshots", n)
	}
	if _, err := e.svc.DeleteVolume(e.ctx, data.ID); err != nil {
		t.Error(err)
	}
}

// A block or a sync snapshot's second failed attempt is tried again, and
// the third ends it.
func TestSnapshotAttempts(t *testing.T) {
	t.Parallel()
	for _, source := range []string{vms.SnapshotVolume, vms.SnapshotSync} {
		t.Run(source, func(t *testing.T) {
			t.Parallel()
			var e *env
			if source == vms.SnapshotVolume {
				e = snapEnv(t)
				_, data := e.withData()
				e.fake.FailNext(providers.ModeSnapshotCreate, madeNothing(providers.ModeSnapshotCreate), madeNothing(providers.ModeSnapshotCreate))
				if _, err := e.svc.TakeSnapshot(e.ctx, data.ID); err != nil {
					t.Fatal(err)
				}
			} else {
				se := newSyncEnv(t)
				e = se.env
				se.pushedHome(map[string]string{"a.txt": "a"})
				if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); err != nil {
					t.Fatal(err)
				}
				se.failWhen(http.StatusInternalServerError, isCopy)
			}
			job := e.pending(vms.KindSnapshotCreate)[0]
			job.Attempts = 2
			if err := e.svc.RunJob(e.ctx, job); err == nil || jobs.IsPermanent(err) {
				t.Errorf("the second attempt: %v", err)
			}
			if n := e.count(`SELECT count(*) FROM snapshots WHERE state = 'creating'`); n != 1 {
				t.Errorf("%d snapshots being taken after the second attempt", n)
			}
			job.Attempts = 3
			if err := e.svc.RunJob(e.ctx, job); err != nil {
				t.Errorf("the third attempt: %v", err)
			}
			if n := e.count(`SELECT count(*) FROM snapshots`); n != 0 {
				t.Errorf("%d snapshots left", n)
			}
		})
	}
}

// A snapshot whose volume can't be read, or a restore whose snapshot can't,
// is tried again: only one that is gone ends it.
func TestSnapshotLookupFails(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	_, data := e.withData()
	n, err := e.svc.TakeSnapshot(e.ctx, data.ID)
	if err != nil {
		t.Fatal(err)
	}
	job := e.pending(vms.KindSnapshotCreate)[0]
	e.unreadable("volumes", data.ID, func() {
		if err := e.run(job); err == nil {
			t.Error("the snapshot's job ended")
		}
	})
	e.runOK(job)
	if n, err = e.svc.GetSnapshot(e.ctx, n.ID); err != nil || n.State != vms.SnapshotAvailable {
		t.Fatalf("snapshot = %+v, %v", n, err)
	}
	vol, err := e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Name: "copy"})
	if err != nil {
		t.Fatal(err)
	}
	job = e.pending(vms.KindVolumeRestore)[0]
	e.unreadable("snapshots", n.ID, func() {
		if err := e.run(job); err == nil {
			t.Error("the restore's job ended")
		}
	})
	e.runOK(job)
	if vol, err = e.svc.GetVolume(e.ctx, vol.ID); err != nil || vol.State != vms.VolumeAvailable {
		t.Errorf("volume = %+v, %v", vol, err)
	}
}

// unreadable runs fn while the row of table with id can't be read.
func (e *env) unreadable(table, id string, fn func()) {
	e.t.Helper()
	e.exec(`UPDATE `+table+` SET size_bytes = 'x' || size_bytes WHERE id = ?`, id)
	fn()
	e.exec(`UPDATE `+table+` SET size_bytes = CAST(substr(size_bytes, 2) AS INTEGER) WHERE id = ?`, id)
}

// A snapshot or a restore that an attempt may have made is kept as lost,
// however its job ends after that, and its owner can delete it, which
// deletes it at the provider.
func TestLostAfterAnUncertainAttempt(t *testing.T) {
	t.Parallel()
	all := []string{"volume-create", "snapshot-create", "volume-from-snapshot", "volume-delete", "snapshot-delete"}
	for _, kind := range []string{vms.KindSnapshotCreate, vms.KindVolumeRestore} {
		for _, end := range []string{"fetch fails", "source gone", "unsupported", "job cancelled"} {
			if kind == vms.KindSnapshotCreate && end == "job cancelled" {
				continue // Only restores are swept.
			}
			t.Run(kind+" "+end, func(t *testing.T) {
				t.Parallel()
				r := fetchEnv(t, all...)
				_, data := r.withData()
				mode, table := providers.ModeSnapshotCreate, "snapshots"
				var id, gone string
				if kind == vms.KindSnapshotCreate {
					n, err := r.svc.TakeSnapshot(r.ctx, data.ID)
					if err != nil {
						t.Fatal(err)
					}
					id, gone = n.ID, `UPDATE volumes SET provider_volume_id = NULL WHERE id = '`+data.ID+`'`
				} else {
					n := r.snapshot(data.ID)
					vol, err := r.svc.RestoreSnapshot(r.ctx, n.ID, vms.RestoreRequest{Name: "copy"})
					if err != nil {
						t.Fatal(err)
					}
					mode, table = providers.ModeVolumeFromSnapshot, "volumes"
					id, gone = vol.ID, `UPDATE snapshots SET state = 'deleting' WHERE id = '`+n.ID+`'`
				}
				job := r.pending(kind)[0]
				r.log()
				attempt := func(n int) error {
					job.Attempts = n
					return r.svc.RunJob(r.ctx, job)
				}
				marked := func() bool {
					return r.count(`SELECT count(*) FROM `+table+` WHERE id = ? AND create_called_at IS NOT NULL`, id) == 1
				}

				works := r.fails(mode, 0)
				if err := attempt(1); err == nil || marked() {
					t.Errorf("a failed fetch: %v, marked %t", err, marked())
				}
				works()
				r.write("no-output", "")
				if err := attempt(2); err == nil || !strings.Contains(err.Error(), "reading the module's outputs: exited with status 1") || !marked() {
					t.Errorf("a failed output: %v, marked %t", err, marked())
				}
				r.remove("no-output")
				wantList(t, "attempts", r.log(), string(mode)+" fetch failed", string(mode))

				switch end {
				case "fetch fails":
					works = r.fails(mode, 0)
				case "source gone":
					r.exec(gone)
				case "unsupported":
					r.lists("volume-delete", "snapshot-delete")
				case "job cancelled":
					if err := r.queue.Cancel(r.ctx, job.ID); err != nil {
						t.Fatal(err)
					}
				}
				if end == "job cancelled" {
					if _, err := r.svc.Sweep(r.ctx); err != nil {
						t.Fatal(err)
					}
				} else if err := attempt(3); err != nil {
					t.Fatal(err)
				}
				works()
				if n := r.count(`SELECT count(*) FROM `+table+` WHERE id = ? AND state = 'lost'`, id); n != 1 {
					t.Fatal("it isn't kept as lost")
				}

				r.recovers(providers.ModeList)
				r.log()
				var err error
				deletes := vms.KindSnapshotDelete
				if table == "snapshots" {
					_, err = r.svc.DeleteSnapshot(r.ctx, id)
				} else {
					deletes = vms.KindVolumeDelete
					_, err = r.svc.DeleteVolume(r.ctx, id)
				}
				if err != nil {
					t.Fatal(err)
				}
				r.runKind(deletes)
				wantList(t, "delete", r.log(), strings.TrimSuffix(table, "s")+"-delete")
				if n := r.count(`SELECT count(*) FROM `+table+` WHERE id = ?`, id); n != 0 {
					t.Error("it is still there after its delete")
				}
			})
		}
	}
}

// A volume whose module was applied, but whose outputs couldn't be read,
// may have been made: a terminate keeps it as lost.
func TestVolumeCreateWithoutOutputs(t *testing.T) {
	t.Parallel()
	r := fetchEnv(t, "volume-create", "volume-detach")
	v, job := r.create(vms.CreateRequest{})
	r.write("no-output", "")
	if err := r.run(job); err == nil {
		t.Error("the create worked")
	}
	wantList(t, "create", r.log(), "volume-create")
	r.remove("no-output")
	r.terminated(v.ID)
	if n := r.count(`SELECT count(*) FROM volumes WHERE state = 'lost'`); n != 1 {
		t.Errorf("%d lost volumes", n)
	}
}

// An OpenTofu create that ended in its plan made nothing, so its mark is
// taken back and the next attempt's is its first. While the plan runs, and
// so for a server killed before the apply, the mark is there.
func TestMarkAroundAPlan(t *testing.T) {
	t.Parallel()
	r := fetchEnv(t, "volume-create", "volume-detach")
	v, job := r.create(vms.CreateRequest{})
	home := r.volumesOf(v.ID)[vms.VolumeHome].ID
	want := func(when string, marked int) {
		t.Helper()
		if n := r.count(`SELECT count(create_called_at) FROM volumes WHERE id = ?`, home); n != marked {
			t.Errorf("%s: %d marks, want %d", when, n, marked)
		}
		if all, inputs := r.count(`SELECT count(*) FROM provider_state WHERE resource_key LIKE '%/volume:' || ?`, home),
			r.count(`SELECT count(*) FROM provider_state WHERE resource_key LIKE '%/volume:' || ? AND kind = 'tofu-inputs'`, home); all != 1 || inputs != 1 {
			t.Errorf("%s: %d kept, %d inputs, want the inputs alone", when, all, inputs)
		}
	}
	r.write("fail-plan", "")
	if err := r.run(job); err == nil {
		t.Error("the refused attempt worked")
	}
	want("refused", 0)
	r.remove("fail-plan")
	if err := r.cut(job, "plan", func() { want("planning", 1) }); err == nil {
		t.Error("the stopped attempt worked")
	}
	want("stopped", 0)
	wantList(t, "applies", r.log(), "")
	r.write("no-output", "")
	if err := r.run(job); err == nil {
		t.Error("the attempt without outputs worked")
	}
	want("applied", 1)
	r.remove("no-output")
	r.terminated(v.ID)
	if n := r.count(`SELECT count(*) FROM volumes WHERE id = ? AND state = 'lost'`, home); n != 1 {
		t.Error("it isn't kept as lost")
	}
}

// A module that no longer lists volume-create, after an attempt that may
// have made a volume, makes the server without volumes: that one is kept
// as lost, and the one never asked for is deleted.
func TestNoVolumesAfterAnUncertainAttempt(t *testing.T) {
	t.Parallel()
	r := fetchEnv(t, "volume-create", "volume-delete")
	v, job := r.create(vms.CreateRequest{})
	works := r.fails(providers.ModeVolumeCreate, 0)
	if err := r.run(job); err == nil {
		t.Error("the first attempt worked")
	}
	works()
	r.write("no-output", "")
	if err := r.run(job); err == nil {
		t.Error("the second attempt worked")
	}
	r.remove("no-output")
	r.lists("volume-delete")
	r.runOK(job)
	wantList(t, "attempts", r.log(), "volume-create fetch failed", "volume-create", "create")
	if all, lost := r.count(`SELECT count(*) FROM volumes`), r.count(`SELECT count(*) FROM volumes WHERE state = 'lost'
		AND attached_vm_id IS NULL`); all != 1 || lost != 1 {
		t.Errorf("%d volumes, %d lost, want 1 lost", all, lost)
	}
	if log := r.eventLog(v.ID); !strings.Contains(log, "it is kept as lost") || !strings.Contains(log, "the provider has no volumes") {
		t.Errorf("progress log = %s", log)
	}
}

// A snapshot or a restore whose provider isn't there was asked of no one:
// it is dropped.
func TestNoProviderMakesNothing(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	_, data := e.withData()
	n := e.snapshot(data.ID)
	if _, err := e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Name: "copy"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.TakeSnapshot(e.ctx, data.ID); err != nil {
		t.Fatal(err)
	}
	for kind, table := range map[string]string{vms.KindSnapshotCreate: "snapshots", vms.KindVolumeRestore: "volumes"} {
		e.exec(`UPDATE ` + table + ` SET provider_id = 'config:gone' WHERE state = 'creating'`)
		job := e.pending(kind)[0]
		for job.Attempts = 1; job.Attempts <= 3; job.Attempts++ {
			if err := e.svc.RunJob(e.ctx, job); (err == nil) != (job.Attempts == 3) {
				t.Errorf("%s, attempt %d: %v", kind, job.Attempts, err)
			}
		}
		if n := e.count(`SELECT count(*) FROM ` + table + ` WHERE state IN ('creating', 'lost')`); n != 0 {
			t.Errorf("%s: %d left", kind, n)
		}
	}
}

// A second server's copy of a home, made once its module could be fetched
// again, is deleted when the module no longer has volume-create for the
// server's data volume.
func TestCopiedHomeAfterAFailedFetch(t *testing.T) {
	t.Parallel()
	r := fetchEnv(t, "volume-create", "snapshot-create", "volume-from-snapshot", "volume-delete")
	tpl := r.template("copy", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local"],
		"home": {"second_server": "snapshot_copy"}}`)
	first, job := r.create(vms.CreateRequest{Template: tpl.ID, Name: "first"})
	r.runOK(job)
	r.snapshot(r.volumesOf(first.ID)[vms.VolumeHome].ID)
	v, job := r.create(vms.CreateRequest{Template: tpl.ID, Name: "second"})
	home := r.volumesOf(v.ID)[vms.VolumeHome]
	r.log()
	works := r.fails(providers.ModeVolumeFromSnapshot, 0)
	if err := r.run(job); err == nil {
		t.Error("the first attempt worked")
	}
	works()
	r.lists("volume-from-snapshot", "volume-delete")
	r.runOK(job)
	r.runKind(vms.KindVolumeDelete)
	wantList(t, "attempts", r.log(), "volume-from-snapshot fetch failed", "volume-from-snapshot", "create", "volume-delete")
	if got, err := r.svc.GetVolume(r.ctx, home.ID); !errors.Is(err, vms.ErrVolumeNotFound) {
		t.Errorf("copy = %+v, %v", got, err)
	}
}

// A claimed server whose provider answers that it has no volumes, after an
// attempt that may have made one, goes on without. That one is lost, and a
// later server gets a new home.
func TestClaimWithoutVolumes(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	v, job := e.claimed()
	e.fake.FailNext(providers.ModeVolumeCreate, timedOut(providers.ModeVolumeCreate), unsupported)
	if err := e.run(job); err == nil {
		t.Error("the first attempt worked")
	}
	e.runOK(job)
	if n, planned := len(e.volumesOf(v.ID)), len(e.plan(v.ID).Volumes); n != 0 || planned != 0 {
		t.Errorf("%d volumes, %d in the plan", n, planned)
	}
	e.terminated(v.ID)
	if n := e.count(`SELECT count(*) FROM volumes WHERE state = 'lost' AND attached_vm_id IS NULL`); n != 1 {
		t.Errorf("%d lost volumes", n)
	}
	// The provider is asked again once its answer is a day old.
	e.clock.Advance(25 * time.Hour)
	next, job := e.create(vms.CreateRequest{Template: "warm", Name: "later"})
	e.runOK(job)
	if home := e.volumesOf(next.ID)[vms.VolumeHome]; home.ProviderVolumeID == "" {
		t.Error("the later server has no home")
	}
}

// OpenTofu goes on recording a removed server's volumes as attached to its
// instance, and refuses to attach them elsewhere, until the terminate has
// them detached. Its instance is asked for while its state is still there.
func TestRemoveWithOpenTofu(t *testing.T) {
	t.Parallel()
	r := fetchEnv(t, "volume-create", "volume-attach", "volume-detach")
	v, job := r.create(vms.CreateRequest{})
	r.runOK(job)
	v, _ = r.svc.Get(r.ctx, v.ID)
	data := r.volumesOf(v.ID)[vms.VolumeData]
	attach := func(id string) error {
		_, err := r.Providers.Call(r.ctx, "fake", "volume:"+data.ID, providers.Request{Mode: providers.ModeVolumeAttach, InstanceID: id,
			Volume: &providers.Volume{ID: data.ProviderVolumeID, Kind: vms.VolumeData}})
		return err
	}
	if err := attach(v.InstanceID); err != nil {
		t.Fatal(err)
	}
	r.log()
	if _, err := r.svc.RemoveOrphan(r.ctx, v.ID, v.InstanceID); err != nil {
		t.Fatal(err)
	}
	term := r.pending(vms.KindTerminate)[0]
	if err := r.run(term); err == nil || !strings.Contains(err.Error(), "still has its instance") {
		t.Errorf("while it runs: %v", err)
	}
	if err := attach("i-2"); err == nil || !strings.Contains(err.Error(), "is attached to "+v.InstanceID) {
		t.Errorf("an attach elsewhere: %v", err)
	}
	r.write("gone", "")
	r.letGo(term)
	wantList(t, "terminate", r.log(), "status", "status", "status", "volume-detach", "volume-detach")
	r.released()
	// Only that i-2 doesn't exist here is in the way now.
	if err := attach("i-2"); err == nil || !strings.Contains(err.Error(), `"i-2" isn't one this provider made`) {
		t.Errorf("an attach once released: %v", err)
	}
}
