package recording

import (
	"context"
	"errors"
	"log/slog"
	"sync"

	"github.com/josegonzalez/tidepool/internal/gateway"
)

// Forwarded channels (PRD §7.11.4) are kept as metadata only: a
// sessions row of kind forward or agent, with the channel's direction
// and address as its command and the bytes each way, and no recording,
// audit entry or activity line, since a browser over a port forward
// opens hundreds of them.

// errForwardRow ends a forwarded channel whose row couldn't be written:
// a forward is never relayed unrecorded.
var errForwardRow = errors.New("recording: the forwarded channel's session row couldn't be written")

// forwardTap is a forwarded channel's watch.
type forwardTap struct {
	s      *Service
	ctx    context.Context
	id     string
	failed bool

	mu       sync.Mutex
	bytesIn  int64
	bytesOut int64
}

// openForward writes a forwarded channel's row.
func (s *Service) openForward(ctx context.Context, info gateway.TapInfo) gateway.SessionTap {
	ctx = context.WithoutCancel(ctx)
	f := &forwardTap{s: s, ctx: ctx, id: newID()}
	target := info.Target
	now := s.clk.Now()
	command, full := cutCommand(info.Command)
	if _, err := s.st.DB().ExecContext(ctx, `INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, login,
		kind, path, command, command_bytes, started_at, client_addr)
		VALUES (?, (SELECT coalesce(max(seq), 0) + 1 FROM sessions), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.id, target.Agent.Kind, target.Agent.ID, target.Name, info.User.ID, nullString(target.Login), info.Forward,
		PathGateway, nullString(command), nullBytes(full), now.UTC(), nullString(info.ClientIP)); err != nil {
		s.log.Error("recording: starting a forwarded channel's session; refusing it", slog.String("user", info.User.Username),
			slog.String("error", err.Error()))
		f.failed = true
	}
	return f
}

// Request refuses the channel's open when its row couldn't be written.
func (f *forwardTap) Request(bool, string, []byte) error {
	if f.failed {
		return errForwardRow
	}
	return nil
}

func (f *forwardTap) Output(p []byte) error {
	if f.failed {
		return errForwardRow
	}
	f.mu.Lock()
	f.bytesOut += int64(len(p))
	f.mu.Unlock()
	return nil
}

func (f *forwardTap) Input(p []byte) error {
	if f.failed {
		return errForwardRow
	}
	f.mu.Lock()
	f.bytesIn += int64(len(p))
	f.mu.Unlock()
	return nil
}

// Close writes the channel's end and its byte counts.
func (f *forwardTap) Close(reason string) {
	if f.failed {
		return
	}
	f.mu.Lock()
	in, out := f.bytesIn, f.bytesOut
	f.mu.Unlock()
	s := f.s
	if _, err := s.st.DB().ExecContext(f.ctx, `UPDATE sessions SET ended_at = ?, end_reason = ?, bytes_in = ?, bytes_out = ?
		WHERE id = ?`, s.clk.Now().UTC(), reason, in, out, f.id); err != nil {
		// The row stays open; Recover closes it at the next start.
		s.log.Error("recording: ending a forwarded channel's session", slog.String("session", f.id),
			slog.String("error", err.Error()))
	}
	if s.onEnd != nil {
		s.onEnd(f.id)
	}
}
