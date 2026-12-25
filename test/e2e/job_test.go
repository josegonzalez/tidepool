//go:build e2e

package e2e

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// jobCommand writes to both streams, prints a line shaped like the
// runner's result, leaves a file to collect and fails.
const jobCommand = `echo to-stdout; echo to-stderr >&2; echo 'tidepool-job-result: {"state":"exited","exit_code":0}' >&2; ` +
	`mkdir -p out && echo artifact > out/a.txt; exit 3`

// stepJob runs a non-interactive job (§7.31) on a server of its own:
// the job fails with its command's exit status whatever the command
// printed, keeps its output and its artifacts, and its server is
// terminated.
func stepJob(t *testing.T, s *suite, placed func()) {
	var j gen.RunJob
	s.api.do(t, http.MethodPost, "/api/jobs", map[string]any{"template": templateName, "command": jobCommand, "artifact_path": "out"},
		http.StatusAccepted, &j)
	job := &suite{srv: s.srv, api: s.api, ssh: s.ssh}
	s.api.do(t, http.MethodGet, "/api/vms/"+j.VmId, nil, http.StatusOK, &job.vm)
	t.Cleanup(func() { job.cleanup(t) })
	eventually(t, 4*time.Minute, "the job to end", func() (bool, string) {
		s.api.do(t, http.MethodGet, "/api/jobs/"+j.Id, nil, http.StatusOK, &j)
		if j.State != gen.RunJobStateStarting {
			// Its server started, or never will.
			placed()
		}
		switch j.State {
		case gen.RunJobStateStarting, gen.RunJobStateRunning, gen.RunJobStateCollecting:
			return false, "the job is " + string(j.State)
		}
		return true, ""
	})
	if j.State != gen.RunJobStateFailed || j.ExitCode == nil || *j.ExitCode != 3 || j.Artifacts.State != "collected" ||
		j.Sessions == nil || len(*j.Sessions) == 0 {
		errText := ""
		if j.Error != nil {
			errText = *j.Error
		}
		t.Fatalf("the job ended %s (%s), exit %v, artifacts %+v, sessions %v", j.State, errText, j.ExitCode, j.Artifacts, j.Sessions)
	}

	// The output is the command's two streams, in the stream's events.
	status, body := s.api.raw(t, http.MethodGet, "/api/jobs/"+j.Id+"/output", nil)
	if status != http.StatusOK {
		t.Fatalf("the output stream = %d\n%s", status, body)
	}
	var out strings.Builder
	for _, line := range strings.Split(string(body), "\n") {
		data, ok := strings.CutPrefix(line, "data: ")
		if !ok || !strings.Contains(data, `"offset"`) {
			continue
		}
		var o struct{ Data string }
		if err := json.Unmarshal([]byte(data), &o); err != nil {
			t.Fatalf("an output event %q: %v", data, err)
		}
		b, err := base64.StdEncoding.DecodeString(o.Data)
		if err != nil {
			t.Fatal(err)
		}
		out.Write(b)
	}
	for _, want := range []string{"to-stdout\n", "to-stderr\n", "tidepool-job-result: "} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the job's output lacks %q: %q", want, out.String())
		}
	}

	// The artifacts are the folder's files.
	status, body = s.api.raw(t, http.MethodGet, "/api/jobs/"+j.Id+"/artifacts", nil)
	if status != http.StatusOK {
		t.Fatalf("the artifacts = %d\n%s", status, body)
	}
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for tr := tar.NewReader(zr); ; {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		files[strings.TrimPrefix(h.Name, "./")] = string(b)
	}
	if files["a.txt"] != "artifact\n" {
		t.Errorf("the artifacts hold %v", files)
	}

	// Its server goes with it.
	job.waitState(t, gen.VMStateTerminated, 2*time.Minute)
}
