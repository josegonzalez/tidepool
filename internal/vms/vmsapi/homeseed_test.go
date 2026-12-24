package vmsapi_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func (e *agentEnv) get(t *testing.T, c *http.Client, path string) apitest.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, e.url+path, nil)
	return e.api.Send(t, c, req)
}

func TestAgentHomeSeedRoutes(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	e.CreateTemplate("seeded", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"home_files": [{"path": ".bashrc", "content": "hi {{user.username}}"}]}`)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	f, _ := zw.Create("notes.txt")
	_, _ = f.Write([]byte("notes"))
	_ = zw.Close()
	a, err := e.Homes.AddArchive(t.Context(), vmstest.Ada, "notes.zip", bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	v, job, err := e.Service.Create(e.Ctx, vms.Creator{UserID: vmstest.Ada, Username: "ada",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Template: "seeded"})
	if err != nil {
		t.Fatal(err)
	}
	e.RunOK(job)
	c := e.agent(t, v.ID)
	resp := e.get(t, c, "/agent/home-seed")
	var seed gen.AgentHomeSeed
	if resp.StatusCode != http.StatusOK || json.Unmarshal(resp.Body, &seed) != nil || len(seed.Files) != 1 ||
		seed.Files[0].Content != "hi ada" || seed.Files[0].Mode != "0644" || len(seed.Archives) != 1 || seed.Archives[0].Id != a.ID ||
		resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("seed = %d %s", resp.StatusCode, resp.Body)
	}
	resp = e.get(t, c, "/agent/home-seed/archives/"+a.ID)
	if resp.StatusCode != http.StatusOK || !bytes.Equal(resp.Body, buf.Bytes()) {
		t.Errorf("archive = %d, %d bytes", resp.StatusCode, len(resp.Body))
	}
	if resp := e.get(t, c, "/agent/home-seed/archives/nope"); resp.StatusCode != http.StatusNotFound ||
		!strings.Contains(string(resp.Body), "not_found") {
		t.Errorf("missing archive = %d %s", resp.StatusCode, resp.Body)
	}
	// An archive whose bytes can't be read is cut short after its
	// headers, which the agent's size check refuses.
	if _, err := e.Store.DB().Exec(`DELETE FROM home_archive_chunks WHERE archive_id = ?`, a.ID); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, e.url+"/agent/home-seed/archives/"+a.ID, nil)
	if r, err := c.Do(req); err == nil {
		body, rerr := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if rerr == nil && len(body) == buf.Len() {
			t.Errorf("a missing archive's bytes = %d", len(body))
		}
	}
	// A terminated server's agent has no seed.
	w := e.serverOf(t, "go-dev")
	cw := e.agent(t, w.ID)
	e.Store.DB().Exec(`UPDATE vms SET state = 'terminated' WHERE id = ?`, w.ID) //nolint:errcheck
	for _, path := range []string{"/agent/home-seed", "/agent/home-seed/archives/" + a.ID} {
		if resp := e.get(t, cw, path); resp.StatusCode != http.StatusNotFound || !strings.Contains(string(resp.Body), "unknown_server") {
			t.Errorf("terminated %s = %d %s", path, resp.StatusCode, resp.Body)
		}
	}
	// A broken store answers 500.
	x := e.serverOf(t, "go-dev")
	cx := e.agent(t, x.ID)
	e.Store.DB().Exec(`UPDATE vms SET template_version = 99 WHERE id = ?`, x.ID) //nolint:errcheck
	if resp := e.get(t, cx, "/agent/home-seed"); resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("broken = %d %s", resp.StatusCode, resp.Body)
	}
	// A host's agent isn't a server's.
	k, csr := agentKey(t)
	hc, err := e.PKI.IssueAgent(pki.Identity{Kind: pki.KindHost, ID: "h1"}, csr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Store.DB().Exec(`INSERT INTO agent_certs (serial, agent_kind, agent_id, not_before, not_after, issued_at)
		VALUES (?, 'host', 'h1', ?, ?, ?)`, hc.Serial, hc.NotBefore, hc.NotAfter, e.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/agent/home-seed", "/agent/home-seed/archives/" + a.ID} {
		if resp := e.get(t, e.client(k, hc.PEM), path); resp.StatusCode != http.StatusForbidden ||
			!strings.Contains(string(resp.Body), "not_a_server") {
			t.Errorf("host %s = %d %s", path, resp.StatusCode, resp.Body)
		}
	}
}

func TestApplyHomeRoute(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	v := h.create("ada", `{"template":"go-dev"}`)
	h.RunAll()
	if err := h.Bootstrap(v.Vm.Id); err != nil {
		t.Fatal(err)
	}
	path := "/api/vms/" + v.Vm.Id + "/home/apply"
	// The agent isn't connected.
	if resp := h.expect("ada", http.MethodPost, path, "", http.StatusConflict); code(t, resp) != "conflict" {
		t.Errorf("no tunnel = %s", resp.Body)
	}
	var confirms []bool
	h.HomeApply = func(_ context.Context, _ string, prev *homeseed.Preview) (homeseed.Result, error) {
		confirms = append(confirms, prev != nil)
		var r homeseed.Result
		r.Wrote(".bashrc", true)
		r.Wrote(".gitconfig", false)
		r.Skip("link", "a symbolic link")
		return r, nil
	}
	var out gen.HomeApplyResult
	h.expect("ada", http.MethodPost, path, "", http.StatusOK).JSON(t, &out)
	if out.Applied || out.WrittenCount != 2 || out.OverwrittenCount != 1 || out.Overwritten[0] != ".bashrc" || out.SkippedCount != 1 ||
		out.Skipped[0].Reason != "a symbolic link" {
		t.Errorf("preview = %+v", out)
	}
	out = gen.HomeApplyResult{}
	h.expect("ada", http.MethodPost, path, `{"confirm": true}`, http.StatusOK).JSON(t, &out)
	if !out.Applied || len(confirms) != 2 || !confirms[1] {
		t.Errorf("apply = %+v, %v", out, confirms)
	}
	// Bob sees no server of ada's; an admin acting on another's server
	// isn't its owner.
	h.expect("bob", http.MethodPost, path, "", http.StatusNotFound)
	b := h.create("bob", `{"template":"go-dev"}`)
	h.expect("ada", http.MethodPost, "/api/vms/"+b.Vm.Id+"/home/apply", "", http.StatusForbidden)
	h.expect("ada", http.MethodPost, path, `{"confirm": "yes"}`, http.StatusBadRequest)
	// A confirmation sends the preview it holds to.
	var got *homeseed.Preview
	h.HomeApply = func(_ context.Context, _ string, prev *homeseed.Preview) (homeseed.Result, error) {
		got = prev
		return homeseed.Result{}, nil
	}
	h.expect("ada", http.MethodPost, path, `{"confirm": true, "overwrite_digest": "d", "overwritten": [".bashrc"]}`, http.StatusOK)
	if got == nil || got.OverwriteDigest != "d" || !slices.Equal(got.Overwritten, []string{".bashrc"}) {
		t.Errorf("preview sent = %+v", got)
	}
	many, _ := json.Marshal(map[string]any{"confirm": true, "overwritten": make([]string, homeseed.MaxListed+1)})
	if c := code(t, h.expect("ada", http.MethodPost, path, string(many), http.StatusBadRequest)); c != "bad_request" {
		t.Errorf("too many paths = %s", c)
	}
	// Previews are limited.
	tooMany := false
	for range vms.MaxHomePreviews + 1 {
		resp := h.do("ada", http.MethodPost, path, "")
		if resp.StatusCode == http.StatusTooManyRequests {
			tooMany = code(t, resp) == "too_many_requests"
			break
		}
	}
	if !tooMany {
		t.Error("previews weren't limited")
	}
	h.Clock.Advance(time.Minute)
	// The agent's failure is a conflict that says why.
	h.HomeApply = func(context.Context, string, *homeseed.Preview) (homeseed.Result, error) {
		return homeseed.Result{}, errors.New("the home isn't a directory")
	}
	if resp := h.expect("ada", http.MethodPost, path, "", http.StatusConflict); !strings.Contains(string(resp.Body), "isn't a directory") {
		t.Errorf("failure = %s", resp.Body)
	}
	// A confirmed apply that can't be audited fails.
	h.HomeApply = func(context.Context, string, *homeseed.Preview) (homeseed.Result, error) {
		return homeseed.Result{}, nil
	}
	h.exec(t, `CREATE TRIGGER fault BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	h.expect("ada", http.MethodPost, path, `{"confirm": true}`, http.StatusInternalServerError)
	h.exec(t, `DROP TRIGGER fault`)
}

// TestPlanJSONVolumes: a plan names its volumes' mounts.
func TestPlanJSONVolumes(t *testing.T) {
	t.Parallel()
	out := vmsapi.PlanJSON(vms.Plan{Volumes: []vms.PlanVolume{{Kind: vms.VolumeHome, MountPath: "/home/ada"}}})
	if out.Volumes == nil || len(*out.Volumes) != 1 || (*out.Volumes)[0].MountPath != "/home/ada" {
		t.Errorf("volumes = %+v", out.Volumes)
	}
	// Without a logger the agent routes log to the default one.
	if vmsapi.MountAgent(vmsapi.AgentOptions{}) == nil {
		t.Error("no routes")
	}
	if out := vmsapi.VMJSON(vms.VM{LastActivityAt: time.Unix(1, 0)}); out.LastActivityAt == nil {
		t.Error("no last activity")
	}
	// A detail whose volumes can't be read fails.
	h := newHarness(t)
	v := h.create("ada", `{"template":"go-dev"}`)
	got, err := h.Service.Get(t.Context(), v.Vm.Id)
	if err != nil {
		t.Fatal(err)
	}
	h.exec(t, `ALTER TABLE volumes RENAME TO volumes_away`)
	if _, err := vmsapi.DetailJSON(t.Context(), h.Service, got); err == nil {
		t.Error("detail without volumes")
	}
	h.exec(t, `ALTER TABLE volumes_away RENAME TO volumes`)
}

// TestAgentArchiveDownloadLimit: an agent downloads at most
// MaxArchiveDownloads archives at once. Two downloads of an archive
// larger than the connections' buffers, whose bodies aren't read, stay
// in flight, so a third is refused.
func TestAgentArchiveDownloadLimit(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	const size = 16 << 20
	_ = tw.WriteHeader(&tar.Header{Name: "zeros", Mode: 0o644, Size: size, Typeflag: tar.TypeReg})
	_, _ = io.CopyN(tw, zeroReader{}, size)
	_ = tw.Close()
	a, err := e.Homes.AddArchive(t.Context(), vmstest.Ada, "big.tar", bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	v := e.serverOf(t, "go-dev")
	c := e.agent(t, v.ID)
	path := "/agent/home-seed/archives/" + a.ID
	for range vmsapi.MaxArchiveDownloads {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, e.url+path, nil)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("download = %d", resp.StatusCode)
		}
	}
	if resp := e.get(t, c, path); resp.StatusCode != http.StatusTooManyRequests ||
		!strings.Contains(string(resp.Body), "too_many_downloads") {
		t.Errorf("a third download = %d %s", resp.StatusCode, resp.Body)
	}
}

// zeroReader reads zeros.
type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// TestPlanJSONHomeSeed: a plan's home seed says whether it waits on the
// home being new.
func TestPlanJSONHomeSeed(t *testing.T) {
	t.Parallel()
	out := vmsapi.PlanJSON(vms.Plan{HomeSeed: &vms.HomeSeedPlan{OnlyIfNew: true}})
	if out.HomeSeed == nil || out.HomeSeed.OnlyIfNew == nil || !*out.HomeSeed.OnlyIfNew {
		t.Errorf("home seed = %+v", out.HomeSeed)
	}
}
