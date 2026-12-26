package homesync_test

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/homesync"
)

// TestWorkerSaysItGetsOn: a worker that is asked to says that it gets on
// while it reads and sends a file, but only every now and then, and one
// that isn't asked to says nothing of it.
func TestWorkerSaysItGetsOn(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		asked bool
		// step is how much time passes between two looks at the clock.
		step time.Duration
		// said is whether the worker says that it gets on.
		said bool
	}{
		"slow":      {true, 10 * time.Second, true},
		"fast":      {true, time.Microsecond, false},
		"not asked": {false, 10 * time.Second, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, src := newStore(t), t.TempDir()
			write(t, src, "big", strings.Repeat("x", 1<<20), 0o644)
			var mu sync.Mutex
			at := time.Now()
			toWorker, fromAgent := io.Pipe()
			toAgent, fromWorker := io.Pipe()
			go func() {
				homesync.Serve(context.Background(), toWorker, fromWorker, func(j homesync.Job, b homesync.Broker) *homesync.Engine {
					e := s.engine(j, b)
					e.Now = func() time.Time {
						mu.Lock()
						defer mu.Unlock()
						at = at.Add(tc.step)
						return at
					}
					return e
				})
				_ = fromWorker.Close()
			}()
			var lines bytes.Buffer
			calls := 0
			job := homesync.Job{Op: homesync.OpPush, Root: src}
			if tc.asked {
				job.OnProgress = func() { calls++ }
			}
			res, err := homesync.Drive(context.Background(), job, fromAgent, io.TeeReader(toAgent, &lines), s)
			if err != nil || res.Files != 1 {
				t.Fatalf("Drive = %+v, %v", res, err)
			}
			// Each question and its answer count too.
			said := strings.Count(lines.String(), `"progress":true`)
			if (said > 2) != tc.said || tc.asked && calls <= said || !tc.asked && calls != 0 {
				t.Errorf("the worker said %d times that it gets on, for %d calls", said, calls)
			}
		})
	}
}
