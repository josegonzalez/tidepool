package recording

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/josegonzalez/tidepool/internal/gateway"
)

// Forwarded channels (PRD §7.11.4) are kept as metadata only: a
// sessions row of kind forward or agent, with the channel's direction
// and address as its command and the bytes each way, and no recording,
// audit entry or activity line, since a browser over a port forward
// opens hundreds of them. Under break-glass a request for a remote forward
// has a row too (§7.35.7), with what the host answered.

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
	// answer and port are a request's for a remote forward.
	answer string
	port   uint32
}

// openForward writes a forwarded channel's row.
func (s *Service) openForward(ctx context.Context, info gateway.TapInfo) gateway.SessionTap {
	ctx = context.WithoutCancel(ctx)
	f := &forwardTap{s: s, ctx: ctx, id: newID(), answer: info.Answer}
	target := info.Target
	now := s.clk.Now()
	command, full := cutCommand(info.Command)
	if _, err := s.st.DB().ExecContext(ctx, `INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, login,
		kind, path, command, command_bytes, started_at, client_addr, forward_answer)
		VALUES (?, (SELECT coalesce(max(seq), 0) + 1 FROM sessions), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.id, target.Agent.Kind, target.Agent.ID, target.Name, info.User.ID, nullString(target.Login), info.Forward,
		PathGateway, nullString(command), nullBytes(full), now.UTC(), nullString(info.ClientIP), nullString(info.Answer)); err != nil {
		s.log.Error("recording: starting a forwarded channel's session; refusing it", slog.String("user", info.User.Username),
			slog.String("error", err.Error()))
		f.failed = true
	}
	return f
}

// ForwardSays says for people what became of a request for a remote forward,
// by its session's Command, ForwardAnswer and ForwardPort, and "" for any
// other session.
func ForwardSays(command, answer string, port int) string {
	switch answer {
	case "":
		return ""
	case gateway.AnswerGranted:
		on := ""
		if port > 0 {
			on = fmt.Sprintf(" on port %d", port)
		} else if strings.HasPrefix(command, "tcpip-forward ") {
			on = " on a port that isn't known"
		}
		return "granted by the host" + on + ", until canceled or the connection ends"
	case gateway.AnswerRefused:
		return "refused by the host"
	case gateway.AnswerNone:
		return "the gateway received no answer from the host"
	case gateway.AnswerNotWanted:
		return "the client asked for no answer, so the host may be listening"
	}
	return "no answer was recorded"
}

var _ gateway.ForwardTap = (*forwardTap)(nil)

// Answered keeps what became of a request for a remote forward, for Close to
// write with the row's end: an answer that can't be written is never claimed.
func (f *forwardTap) Answered(answer string, port uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answer, f.port = answer, port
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
	in, out, answer, port := f.bytesIn, f.bytesOut, f.answer, f.port
	f.mu.Unlock()
	s := f.s
	if _, err := s.st.DB().ExecContext(f.ctx, `UPDATE sessions SET ended_at = ?, end_reason = ?, bytes_in = ?, bytes_out = ?,
		forward_answer = ?, forward_port = ? WHERE id = ?`, s.clk.Now().UTC(), reason, in, out, nullString(answer), nullBytes(int64(port)), f.id); err != nil {
		// The row stays open; Recover closes it at the next start.
		s.log.Error("recording: ending a forwarded channel's session", slog.String("session", f.id),
			slog.String("error", err.Error()))
	}
	if s.onEnd != nil {
		s.onEnd(f.id)
	}
}
