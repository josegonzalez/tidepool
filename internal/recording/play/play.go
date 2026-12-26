package play

import (
	"context"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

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
	// ASCII is set for a terminal that doesn't read UTF-8.
	ASCII bool
	// Width is the terminal's width, when known.
	Width int
}

// maxPiece is how much of an event, in bytes, is written before looking
// whether to stop.
const maxPiece = 1 << 10

// Terminal plays the recording's output on a terminal with its timing until
// it ends or ctx does, and then puts the terminal back.
func Terminal(ctx context.Context, r *castfile.Reader, w io.Writer, o Options) (err error) {
	h, err := r.Header()
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	// The recorder names the terminal's type only for a session with one.
	s := NewScreen(h.Env["TERM"] != "")
	s.ascii = o.ASCII
	if o.Width > 0 {
		s.width = o.Width
	}
	defer func() {
		if _, werr := io.WriteString(w, s.End()); err == nil {
			err = werr
		}
	}()
	start := o.Clock.Now()
	var last, due float64
	return events(ctx, r, "o", func(ev castfile.Event) error {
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
		for data := ev.Data; data != ""; {
			if err := ctx.Err(); err != nil {
				return err
			}
			var part string
			part, data = split(data)
			if err := write(w, s.Write(part)); err != nil {
				return err
			}
		}
		return nil
	})
}

// Plain writes the recording's output as text, at once.
func Plain(ctx context.Context, r *castfile.Reader, w io.Writer) error {
	t := NewText()
	if err := events(ctx, r, "o", func(ev castfile.Event) error { return write(w, t.Write(ev.Data)) }); err != nil {
		return err
	}
	return write(w, t.End())
}

// Size returns the largest width and height the recording's terminal had,
// reading all of the recording.
func Size(ctx context.Context, r *castfile.Reader) (width, height int, err error) {
	h, err := r.Header()
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, 0, err
	}
	width, height = h.Width, h.Height
	err = events(ctx, r, "r", func(ev castfile.Event) error {
		cols, rows, _ := strings.Cut(ev.Data, "x")
		w, werr := strconv.Atoi(cols)
		h, herr := strconv.Atoi(rows)
		if werr == nil && herr == nil {
			width, height = max(width, w), max(height, h)
		}
		return nil
	})
	return width, height, err
}

// split cuts the first piece off data, between characters.
func split(data string) (part, rest string) {
	if len(data) <= maxPiece {
		return data, ""
	}
	n := maxPiece
	for !utf8.RuneStart(data[n]) {
		n--
	}
	return data[:n], data[n:]
}

// events calls fn with each event of a kind until ctx ends.
func events(ctx context.Context, r *castfile.Reader, code string, fn func(castfile.Event) error) error {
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
		if ev.Code != code {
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
