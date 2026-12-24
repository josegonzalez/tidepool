package homesync_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/homesync"
)

// failWriter fails each write after its first ok writes.
type failWriter struct{ ok int }

func (f *failWriter) Write(p []byte) (int, error) {
	if f.ok <= 0 {
		return 0, errors.New("closed")
	}
	f.ok--
	return len(p), nil
}

func TestWorkerProtocolErrors(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	job := `{"op":"push","root":"` + root + `"}` + "\n"
	for name, rest := range map[string]string{
		"eof":      "",
		"not json": "nope\n",
		"broker":   `{"error":"not the lease holder"}` + "\n",
		"too long": strings.Repeat("x", 5<<20) + "\n",
	} {
		var out strings.Builder
		if code := homesync.Serve(context.Background(), strings.NewReader(job+rest), &out, nil); code != 1 {
			t.Errorf("%s: code = %d, out = %s", name, code, out.String())
		}
	}
	// The agent side: a worker it can't write to.
	if _, err := homesync.Drive(context.Background(), homesync.Job{Op: homesync.OpPush}, &failWriter{}, strings.NewReader(""), nil); err == nil {
		t.Error("a closed worker started")
	}
	// A broker's error goes to the worker, and a worker that stops
	// reading ends the drive.
	broker := homesync.BrokerFunc(func(context.Context, []homesync.Op) ([]homesync.Signed, error) { return nil, errors.New("refused") })
	asks := `{"presign":[{"op":"GET","key":"manifest.json"}]}` + "\n"
	if _, err := homesync.Drive(context.Background(), homesync.Job{Op: homesync.OpPush}, &failWriter{ok: 1}, strings.NewReader(asks), broker); err == nil ||
		!strings.Contains(err.Error(), "answering the worker") {
		t.Errorf("drive = %v", err)
	}
}
