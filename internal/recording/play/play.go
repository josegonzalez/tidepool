package play

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/recording/castfile"
)

// maxWait bounds a pause, whatever a recording says.
const maxWait = 1e9

// Options are how a recording is played.
type Options struct {
	// Speed is how many times faster than recorded it plays, over 0.
	Speed float64
	// MaxPause is the longest pause of the recording, before Speed; 0
	// keeps them all.
	MaxPause time.Duration
	Clock    clock.Clock
}

// Terminal plays the recording's output on a terminal with its timing until
// it ends or ctx does, and then puts the terminal back.
func Terminal(ctx context.Context, r *castfile.Reader, w io.Writer, o Options) (err error) {
	h, err := r.Header()
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	// The recorder names the terminal's type only for a session with one.
	s := NewScreen(h.Env["TERM"] != "")
	defer func() {
		if _, werr := io.WriteString(w, s.End()); err == nil {
			err = werr
		}
	}()
	start := o.Clock.Now()
	var last, due float64
	return output(ctx, r, func(ev castfile.Event) error {
		pause := max(ev.At-last, 0)
		last = max(last, ev.At)
		if o.MaxPause > 0 {
			pause = min(pause, o.MaxPause.Seconds())
		}
		// Each event has its time from the start, so what writing takes
		// doesn't add up.
		due += pause / o.Speed
		wait := time.Duration(min(due-o.Clock.Since(start).Seconds(), maxWait) * float64(time.Second))
		if err := sleep(ctx, o.Clock, wait); err != nil {
			return err
		}
		return write(w, s.Write(ev.Data))
	})
}

// Plain writes the recording's output as text, at once.
func Plain(ctx context.Context, r *castfile.Reader, w io.Writer) error {
	t := NewText()
	if err := output(ctx, r, func(ev castfile.Event) error { return write(w, t.Write(ev.Data)) }); err != nil {
		return err
	}
	return write(w, t.End())
}

// output calls fn with each output event until ctx ends.
func output(ctx context.Context, r *castfile.Reader, fn func(castfile.Event) error) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		ev, err := r.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if ev.Code != "o" {
			continue
		}
		if err := fn(ev); err != nil {
			return err
		}
	}
}

func write(w io.Writer, s string) error {
	if s == "" {
		return nil
	}
	_, err := io.WriteString(w, s)
	return err
}

func sleep(ctx context.Context, clk clock.Clock, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := clk.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C():
		return nil
	}
}
