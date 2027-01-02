//go:build dockere2e

package dockerprovider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/providers/script"
)

// image is a small image whose container keeps running, as a server's
// does, and stops at once on SIGTERM; the tests build it from busybox.
const image = "tidepool-docker-provider-test:1"

var buildOnce = sync.OnceValue(func() error {
	cmd := exec.Command("docker", "build", "--quiet", "--tag", image, "-")
	cmd.Stdin = strings.NewReader("FROM busybox:1.37\nCMD [\"sh\", \"-c\", \"trap 'exit 0' TERM; sleep 86400 & wait\"]\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return errors.New(string(out))
	}
	return nil
})

// dockerHost is the Docker the tests use: DOCKER_HOST, or else the
// current docker context's endpoint, since the script is given only
// DOCKER_HOST and would otherwise use /var/run/docker.sock.
var dockerHost = sync.OnceValues(func() (string, error) {
	if h := os.Getenv("DOCKER_HOST"); h != "" {
		return h, nil
	}
	out, err := exec.Command("docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}").Output()
	if err != nil {
		return "", fmt.Errorf("docker context inspect: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
})

func scriptPath(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", "examples", "providers", "docker", "provider.sh"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// newProvider returns the example as a declared script provider with env
// on top of the test's Docker host, PATH and sizes.
func newProvider(t *testing.T, env map[string]string) providers.Provider {
	t.Helper()
	if err := buildOnce(); err != nil {
		t.Fatalf("building %s: %v", image, err)
	}
	host, err := dockerHost()
	if err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{
		"PATH":                  os.Getenv("PATH"),
		"DOCKER_HOST":           host,
		"DOCKER_PROVIDER_SIZES": "small=0.5:128m,large=1:256m",
	}
	for k, v := range env {
		vars[k] = v
	}
	decl := config.Provider{Name: "docker", Type: config.ProviderTypeScript,
		Script: config.ProviderScript{Path: scriptPath(t), Timeout: config.Duration(5 * time.Minute)}}
	b, _ := json.Marshal(vars)
	if err := (&decl.Env).UnmarshalJSON(b); err != nil {
		t.Fatal(err)
	}
	return script.New(decl, script.Options{RunDir: filepath.Join(t.TempDir(), "runs")})
}

func template(options map[string]string) *providers.Template {
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		arch = ""
	}
	return &providers.Template{ID: "tpl", Version: 1, Image: image, Size: "small", Arch: arch, ProviderOptions: options}
}

func TestConforms(t *testing.T) {
	t.Parallel()
	sweep(t, "tidepool.installation=e2e-docker-conforms")
	providertest.RunWith(t, func(t *testing.T) providers.Provider { return newProvider(t, nil) },
		providertest.Options{Template: template(map[string]string{"runtime": "runc"}), Region: "local",
			Labels: map[string]string{"tidepool.installation": "e2e-docker-conforms"}})
}

func TestConformsWithBindStorage(t *testing.T) {
	t.Parallel()
	root := bindRoot(t)
	sweep(t, "tidepool.installation=e2e-docker-conforms-bind")
	providertest.RunWith(t, func(t *testing.T) providers.Provider {
		return newProvider(t, map[string]string{"DOCKER_PROVIDER_BIND_ROOT": root})
	}, providertest.Options{Template: template(map[string]string{"storage": "bind"}), Region: "local",
		Labels: map[string]string{"tidepool.installation": "e2e-docker-conforms-bind"}})
}

// bindRoot is a host folder for bind storage. The helper container
// writes in it as root, so it is removed through Docker too.
func bindRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Cleanup(func() {
		_ = exec.Command("docker", "run", "--rm", "--mount", "type=bind,src="+root+",dst=/r", "busybox:1.37",
			"sh", "-c", "rm -rf /r/*").Run()
	})
	return root
}

// sweep removes, when the test ends, the containers and volumes with
// the label, so a test that stops early leaves nothing behind. It is
// registered after bindRoot's cleanup, so it runs before it.
func sweep(t *testing.T, label string) {
	t.Helper()
	t.Cleanup(func() {
		// Containers first: a volume in use can't be removed.
		for _, kind := range []string{"container", "volume"} {
			args := []string{kind, "ls", "--quiet", "--filter", "label=" + label}
			if kind == "container" {
				args = append(args, "--all")
			}
			out, err := exec.Command("docker", args...).Output()
			if err != nil {
				t.Logf("listing %ss: %v", kind, err)
				continue
			}
			if ids := strings.Fields(string(out)); len(ids) > 0 {
				_ = exec.Command("docker", append([]string{kind, "rm", "--force"}, ids...)...).Run()
			}
		}
	})
}

// call makes one call, failing the test on an error.
func call(t *testing.T, p providers.Provider, req providers.Request, out any) {
	t.Helper()
	req.Version, req.Provider = providers.ContractVersion, "docker"
	resp, err := p.Call(context.Background(), req)
	if err != nil {
		var pe *providers.Error
		if errors.As(err, &pe) {
			t.Fatalf("%s: %v\n%s", req.Mode, err, pe.Stderr)
		}
		t.Fatalf("%s: %v", req.Mode, err)
	}
	if err := providers.CheckResult(req.Mode, resp); err != nil {
		t.Fatalf("%s: %v", req.Mode, err)
	}
	if out != nil {
		if err := resp.Decode(out); err != nil {
			t.Fatal(err)
		}
	}
}

func dockerExec(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).Output()
	if err != nil {
		t.Fatalf("docker %v: %v", args, err)
	}
	return string(out)
}

// TestSnapshotsKeepData writes a file into a volume through a server,
// snapshots it, and finds it in a volume made from the snapshot and in
// a server's home, the user-data copied in beside it.
func TestSnapshotsKeepData(t *testing.T) {
	t.Parallel()
	for _, storage := range []string{"volume", "bind"} {
		t.Run(storage, func(t *testing.T) {
			t.Parallel()
			root := bindRoot(t)
			p := newProvider(t, map[string]string{"DOCKER_PROVIDER_BIND_ROOT": root})
			tpl := template(map[string]string{"storage": storage})
			labels := map[string]string{"tidepool.installation": "e2e-" + storage}
			sweep(t, "tidepool.installation=e2e-"+storage)

			var vol providers.VolumeResult
			call(t, p, providers.Request{Mode: providers.ModeVolumeCreate, Region: "local", Labels: labels, Template: tpl}, &vol)
			var created providers.CreateResult
			call(t, p, providers.Request{Mode: providers.ModeCreate, Region: "local", Labels: labels, Template: tpl,
				UserData: "#!/bin/sh\necho '$(not run)'\n",
				Volumes:  []providers.Volume{{ID: vol.VolumeID, Kind: "home", MountPath: "/home"}}}, &created)
			name := strings.TrimPrefix(created.InstanceID, "local:")
			dockerExec(t, "exec", name, "sh", "-c", "echo kept > /home/file && mkdir -p /home/a/b && touch /home/a/b/c")
			if got := dockerExec(t, "exec", name, "cat", "/etc/tidepool/user-data"); got != "#!/bin/sh\necho '$(not run)'\n" {
				t.Errorf("user-data = %q", got)
			}
			// A volume in use isn't deleted.
			if _, err := p.Call(context.Background(), providers.Request{Version: providers.ContractVersion, Provider: "docker",
				Mode: providers.ModeVolumeDelete, Volume: &providers.Volume{ID: vol.VolumeID}}); err == nil {
				t.Error("volume-delete removed a volume in use")
			}
			call(t, p, providers.Request{Mode: providers.ModeDestroy, InstanceID: created.InstanceID}, nil)

			var snap providers.SnapshotResult
			call(t, p, providers.Request{Mode: providers.ModeSnapshotCreate, Volume: &providers.Volume{ID: vol.VolumeID}, Labels: labels}, &snap)
			var restored providers.VolumeResult
			call(t, p, providers.Request{Mode: providers.ModeVolumeFromSnapshot, SnapshotID: snap.SnapshotID, Region: "local",
				Labels: labels, Template: tpl}, &restored)
			call(t, p, providers.Request{Mode: providers.ModeCreate, Region: "local", Labels: labels, Template: tpl,
				Volumes: []providers.Volume{{ID: restored.VolumeID, Kind: "home", MountPath: "/home"}}}, &created)
			name = strings.TrimPrefix(created.InstanceID, "local:")
			if got := dockerExec(t, "exec", name, "cat", "/home/file"); got != "kept\n" {
				t.Errorf("restored file = %q", got)
			}
			call(t, p, providers.Request{Mode: providers.ModeDestroy, InstanceID: created.InstanceID}, nil)
			call(t, p, providers.Request{Mode: providers.ModeSnapshotDelete, SnapshotID: snap.SnapshotID}, nil)
			for _, id := range []string{vol.VolumeID, restored.VolumeID} {
				call(t, p, providers.Request{Mode: providers.ModeVolumeDelete, Volume: &providers.Volume{ID: id}}, nil)
			}
			// The bind folders, nested folders and all, are gone.
			if left := dockerExec(t, "run", "--rm", "--mount", "type=bind,src="+root+",dst=/r", "busybox:1.37", "ls", "-A", "/r"); left != "" {
				t.Errorf("left in the bind root: %q", left)
			}
		})
	}
}

// TestRefusesWhatTheOperatorDoesNotAllow checks a template can't choose a
// runtime or network the operator didn't list.
func TestRefusesWhatTheOperatorDoesNotAllow(t *testing.T) {
	t.Parallel()
	p := newProvider(t, nil)
	for _, options := range []map[string]string{{"runtime": "privileged"}, {"network": "host"}, {"storage": "bind"}, {"color": "blue"}} {
		_, err := p.Call(context.Background(), providers.Request{Version: providers.ContractVersion, Provider: "docker",
			Mode: providers.ModeCreate, Region: "local", Template: template(options)})
		var pe *providers.Error
		if !errors.As(err, &pe) || pe.Kind != providers.KindExit || !strings.Contains(pe.Stderr, "provider_options.") {
			t.Errorf("%v: err = %v", options, err)
		}
	}
}

// TestDeleteWithoutID checks a delete for a create that gave no id finds
// what it made by its labels, or a bind folder by its name, whatever is in
// it, and nothing of anybody else's.
func TestDeleteWithoutID(t *testing.T) {
	t.Parallel()
	const installation = "e2e-docker-no-id"
	root := bindRoot(t)
	p := newProvider(t, map[string]string{"DOCKER_PROVIDER_BIND_ROOT": root})
	sweep(t, "tidepool.installation="+installation)
	sweep(t, "tidepool.installation="+installation+"-2")
	sweep(t, "e2e-docker-no-id-decoy")
	labels := func(installation, volume string) map[string]string {
		return map[string]string{"tidepool.installation": installation, "tidepool.volume": volume}
	}
	create := func(l map[string]string, storage string) string {
		t.Helper()
		var vol providers.VolumeResult
		call(t, p, providers.Request{Mode: providers.ModeVolumeCreate, Region: "local", Labels: l,
			Template: template(map[string]string{"storage": storage})}, &vol)
		return strings.TrimPrefix(vol.VolumeID, "local:")
	}
	remove := func(mode providers.Mode, l map[string]string) {
		t.Helper()
		call(t, p, providers.Request{Mode: mode, Region: "local", Labels: l, Volume: &providers.Volume{Kind: "home"}}, nil)
	}
	volumes := func() string {
		t.Helper()
		out := dockerExec(t, "volume", "ls", "--quiet")
		return "\n" + out
	}

	mine, other, foreign := create(labels(installation, "v1"), "volume"), create(labels(installation, "v2"), "volume"),
		create(labels(installation+"-2", "v1"), "volume")
	var snap providers.SnapshotResult
	snapLabels := labels(installation, "v1")
	snapLabels["tidepool.snapshot"] = "s1"
	call(t, p, providers.Request{Mode: providers.ModeSnapshotCreate, Region: "local", Labels: snapLabels,
		Volume: &providers.Volume{ID: "local:" + mine}}, &snap)
	snapshot := strings.TrimPrefix(snap.SnapshotID, "local:")
	// Volumes without the labels, or without this script's own, whose kind
	// it is that marks what it made.
	bare := "tpv-e2e0000000000001"
	dockerExec(t, "volume", "create", "--label", "e2e-docker-no-id-decoy", bare)
	unkind := "tpv-e2e0000000000002"
	dockerExec(t, "volume", "create", "--label", "e2e-docker-no-id-decoy", "--label", "tidepool.installation="+installation,
		"--label", "tidepool.volume=v1", unkind)

	remove(providers.ModeVolumeDelete, labels(installation, "v1"))
	remove(providers.ModeVolumeDelete, labels(installation, "v1"))
	left := volumes()
	if strings.Contains(left, "\n"+mine+"\n") {
		t.Error("the volume is still there")
	}
	for what, name := range map[string]string{"another server's": other, "another installation's": foreign, "its snapshot": snapshot,
		"one without labels": bare, "one of no kind": unkind} {
		if !strings.Contains(left, "\n"+name+"\n") {
			t.Errorf("%s (%s) was deleted", what, name)
		}
	}
	remove(providers.ModeSnapshotDelete, map[string]string{"tidepool.installation": installation, "tidepool.snapshot": "s1"})
	if left := volumes(); strings.Contains(left, "\n"+snapshot+"\n") || !strings.Contains(left, "\n"+other+"\n") {
		t.Error("the snapshot is still there, or another volume isn't")
	}

	// A folder that a restore was cut short in holds data already.
	folder, kept := create(labels(installation, "v1"), "bind"), create(labels(installation, "v2"), "bind")
	dockerExec(t, "run", "--rm", "--mount", "type=bind,src="+root+",dst=/r", "busybox:1.37",
		"sh", "-c", "mkdir /r/"+folder+"/a && echo x > /r/"+folder+"/a/b && echo x > /r/"+kept+"/b")
	remove(providers.ModeVolumeDelete, labels(installation, "v1"))
	if got := dockerExec(t, "run", "--rm", "--mount", "type=bind,src="+root+",dst=/r", "busybox:1.37", "sh", "-c", "cd /r && ls -d * */b"); got != kept+"\n"+kept+"/b\n" {
		t.Errorf("in the bind root: %q, want only %s", got, kept)
	}
}
