package runsapi_test

import (
	"archive/tar"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/runs"
	"github.com/josegonzalez/tidepool/internal/runs/runsapi"
)

// status sends a request whose answer the spec doesn't describe, as a
// failure of the store, and returns its status.
func (h *harness) status(method, target string) int {
	h.t.Helper()
	w := httptest.NewRecorder()
	h.h.ServeHTTP(w, h.request("bob", method, target, ""))
	return w.Code
}

func (h *harness) exec(query string) {
	h.t.Helper()
	if _, err := h.Store.DB().Exec(query); err != nil {
		h.t.Fatal(err)
	}
}

// An output stream ends when the service stops, so it doesn't hold up
// the control server's shutdown.
func TestOutputStreamEndsWithTheService(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	j := h.Start(runs.StartRequest{})
	h.Run(j)
	s := h.open("/api/jobs/"+j.ID+"/output", "")
	s.until("data: ")
	select {
	case <-h.Jobs.Done():
		t.Fatal("the service is done before it stopped")
	default:
	}
	h.Stop()
	rest, err := io.ReadAll(s.r)
	if err != nil || strings.Contains(string(rest), "event: end") {
		t.Errorf("the stream of a job that goes on ended with %q, %v", rest, err)
	}
	// The stream's place is free again.
	if got := h.status(http.MethodGet, "/api/jobs/"+j.ID); got != http.StatusOK {
		t.Errorf("GET of the job after the stop = %d", got)
	}
}

// A stream whose job can't be read any more ends.
func TestOutputStreamJobUnreadable(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	j := h.Start(runs.StartRequest{})
	h.Run(j)
	s := h.open("/api/jobs/"+j.ID+"/output", "")
	s.until("data: ")
	h.Stop()
	if _, err := io.ReadAll(s.r); err != nil {
		t.Fatal(err)
	}
	// A new stream reads the job once more than the store allows.
	h.exec(`ALTER TABLE sessions RENAME TO gone`)
	if got := h.status(http.MethodGet, "/api/jobs/"+j.ID+"/output"); got != http.StatusInternalServerError {
		t.Errorf("a stream of a job that can't be read = %d", got)
	}
}

func TestStoreFailures(t *testing.T) {
	t.Parallel()
	t.Run("files", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		j := h.Start(runs.StartRequest{})
		h.exec(`ALTER TABLE run_job_files RENAME TO gone`)
		if got := h.status(http.MethodGet, "/api/jobs/"+j.ID); got != http.StatusInternalServerError {
			t.Errorf("GET of a job whose files can't be read = %d", got)
		}
		if _, err := runsapi.DetailJSON(t.Context(), h.Jobs, j); err == nil {
			t.Error("DetailJSON without the files table is no error")
		}
		// A list doesn't read them.
		if got := h.status(http.MethodGet, "/api/jobs"); got != http.StatusOK {
			t.Errorf("the list = %d", got)
		}
	})
	t.Run("list", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.Stop()
		h.exec(`ALTER TABLE run_jobs RENAME TO gone`)
		if got := h.status(http.MethodGet, "/api/jobs"); got != http.StatusInternalServerError {
			t.Errorf("the list without its table = %d", got)
		}
	})
	t.Run("download audit", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		j := h.Start(runs.StartRequest{ArtifactPath: "dist"})
		h.Run(j).End(h.Result(j.ID, 0), 0)
		var bundle bytes.Buffer
		tw := tar.NewWriter(&bundle)
		_ = tw.WriteHeader(&tar.Header{Name: "app", Typeflag: tar.TypeReg, Mode: 0o644, Size: 3})
		_, _ = tw.Write([]byte("bin"))
		_ = tw.Close()
		c := h.Next()
		c.Write(bundle.String())
		c.End("", 0)
		h.Await(j.ID, func(j runs.Job) bool { return j.State.Final() })
		h.exec(`CREATE TRIGGER fault BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected'); END`)
		if got := h.status(http.MethodGet, "/api/jobs/"+j.ID+"/artifacts"); got != http.StatusInternalServerError {
			t.Errorf("a download that can't be audited = %d", got)
		}
	})
}

func TestJobJSON(t *testing.T) {
	t.Parallel()
	j := runsapi.JobJSON(runs.Job{ID: "j1", State: runs.StateFailed, KeepOnFailure: true,
		KeepRefused: "you have 3 of your 3 concurrent servers", Warnings: []string{"close to a quota"}})
	if j.KeepRefused == nil || *j.KeepRefused != "you have 3 of your 3 concurrent servers" || j.ServerKept ||
		j.Warnings == nil || len(*j.Warnings) != 1 || j.Sessions != nil || j.Artifacts.List != nil {
		t.Errorf("JobJSON = %+v", j)
	}
	if j := runsapi.JobJSON(runs.Job{ID: "j1"}); j.KeepRefused != nil || j.Warnings != nil {
		t.Errorf("JobJSON of a job with nothing to say = %+v", j)
	}
	// The routes work with the clock and heartbeat they are given none of.
	e := newHarness(t)
	routes := runsapi.New(runsapi.Options{Service: e.Jobs})
	if routes == nil {
		t.Fatal("no routes")
	}
}
