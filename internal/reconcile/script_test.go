package reconcile

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/providers/script"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// TestScriptProvider checks a real script's list: it answers the
// instances in a file beside it, and no other mode.
func TestScriptProvider(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	list := filepath.Join(dir, "instances.json")
	path := filepath.Join(dir, "provider.sh")
	exectest.Write(t, path, `#!/bin/sh
[ "$1" = list ] || exit 64
cat >/dev/null
printf '{"result": {"instances": %s}}' "$(cat '`+list+`')"
`)
	runs := filepath.Join(dir, "runs")
	check(t, os.Mkdir(runs, 0o700))
	r := script.New(config.Provider{Name: "fake", Type: config.ProviderTypeScript, Script: config.ProviderScript{Path: path, Timeout: config.DefaultProviderTimeout}},
		script.Options{RunDir: runs})
	e := newEnv(t, r)
	inst := e.Service.Installation()
	check(t, os.WriteFile(list, []byte(`[
		{"instance_id": "box:one", "state": "running", "labels": {"`+vms.LabelInstallation+`": "`+inst+`", "`+vms.LabelVM+`": "`+ghost+`"}},
		{"instance_id": "box:two", "state": "stopped", "labels": {"`+vms.LabelInstallation+`": "someone-else"}},
		{"instance_id": "", "state": "pending", "labels": {"`+vms.LabelInstallation+`": "`+inst+`", "`+vms.LabelVM+`": "bbbbbbbbbbbbbbbbbbbbbbbbbb"}}
	]`), 0o600))
	wantKinds(t, e.checkNow(), "orphan_resource  bbbbbbbbbbbbbbbbbbbbbbbbbb", "orphan_resource box:one "+ghost)
	// Destroying is a mode the script doesn't support: the job fails at
	// once, and the item stays.
	items, _, err := e.svc.List(e.Ctx)
	check(t, err)
	job, err := e.svc.Destroy(e.Ctx, items[1].ID)
	check(t, err)
	if err := e.svc.runDestroy(e.Ctx, job); err == nil {
		t.Fatal("destroyed with a script that can't")
	}
	check(t, os.WriteFile(list, []byte(`[]`), 0o600))
	wantKinds(t, e.checkNow())
}
