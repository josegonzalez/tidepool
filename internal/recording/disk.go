package recording

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

// The disk reserve (PRD §7.16). Tidepool keeps retention.recordings.
// disk_reserve free on the disk the recordings are written to. Below it,
// new shell, command and subsystem sessions are refused with a message
// saying why, and admins are told in their feed (once each time the free
// space falls below the reserve) and on "Needs attention" while it
// stays below. Sessions already running keep recording until
// DiskCritical is free (or the reserve, when that is smaller); then each
// recorded session ends at its next write, with a message in the
// session, and its recording is closed whole. Metadata-only sessions and
// forwarded channels write nothing to the recordings folder and keep
// running. Direct sessions, which agents record on their servers, aren't
// refused; their uploads wait while the disk is critically full
// (AppendDirect). Recordings are never deleted ahead of their retention
// to make room.

// DiskCritical is the free space below which running recorded sessions
// end.
const DiskCritical = 1 << 30

// DiskCheckEvery is how often RunDiskWatch looks at the free space; a
// session's start looks at it each time.
const DiskCheckEvery = 10 * time.Second

// EndDiskFull is why a session the disk reserve ended, ended.
const EndDiskFull = "disk_full"

// actionDiskLow is the admins' feed entry when the free space falls
// below the reserve.
const actionDiskLow = "recording.disk_low"

// What a user sees when the disk is low, after "tidepool: " (PRD
// §7.16).
var (
	refuseDisk = &gateway.Refusal{Code: EndDiskFull,
		Message: "the control server's disk is almost full; new sessions are refused until an admin frees space"}
	endDisk = &gateway.Refusal{Code: EndDiskFull, Message: "session ended: the control server's disk is almost full"}
)

// DiskStatus is the free space under the recordings folder as last
// looked at.
type DiskStatus struct {
	// Free is the space available, in bytes; Reserve is
	// retention.recordings.disk_reserve.
	Free, Reserve int64
	// Low is set below the reserve, and Critical below DiskCritical.
	Low, Critical bool
	At            time.Time
	// Err is why the free space couldn't be read, "" when it was.
	Err string
}

// diskWatch is what the Service knows of the free space.
type diskWatch struct {
	critical atomic.Bool
	// free returns the space available on the filesystem holding path;
	// statfs but in tests.
	free func(path string) (int64, error)

	mu      sync.Mutex
	last    DiskStatus
	alerted bool
}

func newDiskWatch() *diskWatch { return &diskWatch{free: statfsFree} }

// statfsFree is the space an unprivileged process may use on the
// filesystem holding path.
func statfsFree(path string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil //nolint:gosec,unconvert // G115: block counts fit; Bsize's type differs by OS
}

// reserve is retention.recordings.disk_reserve, 0 without a
// configuration.
func (s *Service) reserve() int64 {
	if s.o.Config == nil {
		return 0
	}
	return int64(s.o.Config().Retention.Recordings.DiskReserve)
}

// CheckDisk looks at the free space now, and tells the admins' feed when
// it has fallen below the reserve since the last look that found it
// above. Without a reserve it looks at nothing.
func (s *Service) CheckDisk(ctx context.Context) DiskStatus {
	reserve := s.reserve()
	if reserve <= 0 {
		return DiskStatus{}
	}
	dir := filepath.Join(s.o.DataDir(), Dir)
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		dir = s.o.DataDir()
	}
	st := DiskStatus{Reserve: reserve, At: s.clk.Now()}
	free, err := s.disk.free(dir)
	if err != nil {
		// A disk that can't be read refuses nothing: a session that
		// can't write its recording still fails closed.
		st.Err = err.Error()
		s.log.Error("recording: reading the free disk space", slog.String("error", st.Err))
	} else {
		st.Free = free
		st.Low = free < reserve
		st.Critical = free < min(int64(DiskCritical), reserve)
	}
	s.disk.critical.Store(st.Critical)
	d := s.disk
	d.mu.Lock()
	alert := st.Low && !d.alerted
	switch {
	case st.Low:
		d.alerted = true
	case err == nil:
		d.alerted = false
	}
	d.last = st
	d.mu.Unlock()
	if alert {
		s.log.Warn("recording: the free disk space is below the reserve; refusing new sessions",
			slog.Int64("free", st.Free), slog.Int64("reserve", st.Reserve))
		if _, err := s.o.Feed.Record(context.WithoutCancel(ctx), activity.Entry{Kind: activity.KindLifecycle,
			Action: actionDiskLow, TargetType: "server", TargetName: "control server",
			Summary: "the disk has " + humanBytes(st.Free) + " free, below its reserve of " + humanBytes(st.Reserve) +
				"; new sessions are refused until space is freed"}); err != nil {
			s.log.Error("recording: telling admins the disk is low", slog.String("error", err.Error()))
		}
	}
	return st
}

// Disk returns the free space as last looked at, for "Needs attention".
func (s *Service) Disk() DiskStatus {
	s.disk.mu.Lock()
	defer s.disk.mu.Unlock()
	return s.disk.last
}

// RunDiskWatch looks at the free space at once and every DiskCheckEvery
// until ctx ends.
func (s *Service) RunDiskWatch(ctx context.Context) {
	if s.reserve() <= 0 && s.o.Config == nil {
		return
	}
	t := s.clk.NewTicker(DiskCheckEvery)
	defer t.Stop()
	for {
		s.CheckDisk(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C():
		}
	}
}

// diskRefusal refuses a session starting while the free space is below
// the reserve, audited as a failed session.start, and is nil otherwise.
func (s *Service) diskRefusal(ctx context.Context, info gateway.TapInfo, kind string) error {
	if !s.CheckDisk(ctx).Low {
		return nil
	}
	pattern := "ssh"
	switch {
	case info.Web:
		pattern = "web"
	case info.Mosh:
		pattern = "mosh"
	case info.Job != "":
		pattern = "job"
	}
	actx := audit.WithRequest(ctx, audit.Request{ClientIP: info.ClientIP, Pattern: pattern})
	if err := s.o.Recorder.Record(actx, audit.Entry{Action: auditStart, Outcome: audit.OutcomeFailure, Code: EndDiskFull,
		Actor:   &audit.Actor{Kind: audit.KindUser, ID: info.User.ID, Name: info.User.Username},
		Target:  audit.Target{Type: info.Target.Agent.Kind, ID: info.Target.Agent.ID, Name: info.Target.Name},
		Details: map[string]any{"kind": kind, "error": refuseDisk.Message}}); err != nil {
		s.log.Error("recording: auditing a refused session", slog.String("error", err.Error()))
	}
	return refuseDisk
}

// diskCritical reports whether running recorded sessions must end.
func (s *Service) diskCritical() bool { return s.disk != nil && s.disk.critical.Load() }

// humanBytes says a byte count as the feed does: 4.2 GiB.
func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + " B"
	}
	units := []string{"KiB", "MiB", "GiB", "TiB", "PiB"}
	f, i := float64(n)/unit, 0
	for f >= unit && i < len(units)-1 {
		f /= unit
		i++
	}
	whole := int64(f)
	tenth := int64((f - float64(whole)) * 10)
	if tenth == 0 || whole >= 100 {
		return strconv.FormatInt(whole, 10) + " " + units[i]
	}
	return strconv.FormatInt(whole, 10) + "." + strconv.FormatInt(tenth, 10) + " " + units[i]
}
