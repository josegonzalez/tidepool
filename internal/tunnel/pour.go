package tunnel

import (
	"errors"
	"io"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
)

const (
	// pourBuffers and pourBuffer are how much of a stream is read ahead
	// of a local service that is slow to take it.
	pourBuffers = 2
	pourBuffer  = 32 << 10
	// probeEvery is how often a stream is asked whether it is still
	// there while its service takes nothing.
	probeEvery = time.Second
)

// pour copies src, which reads from the stream s, to dst, and returns
// once src has ended and dst has taken all of it, or a write to dst
// failed; the rest of src is then dropped.
//
// It reads and writes apart, so a dst that takes nothing, as a service
// stopped at a breakpoint, doesn't hide that the stream is gone: over is
// called, on the reading goroutine, once src has ended, with nil for a
// clean end, whatever dst does. A closed yamux stream says so only once
// what it buffers has been read, or when it is reset, closeTimeout after
// the other side closed it. A read into an empty slice meets the reset
// without taking anything, so that is asked while there is no room.
func pour(dst io.Writer, src, s io.Reader, clk clock.Clock, over func(error)) error {
	full, free := make(chan []byte, pourBuffers), make(chan []byte, pourBuffers)
	for range pourBuffers {
		free <- make([]byte, pourBuffer)
	}
	var end error
	go func() {
		for end == nil {
			b, err := room(free, s, clk)
			n := 0
			if err == nil {
				n, err = src.Read(b)
			}
			if n > 0 {
				full <- b[:n]
			} else if err == nil {
				free <- b
			}
			end = err
		}
		if errors.Is(end, io.EOF) {
			end = nil
		}
		err := end
		close(full)
		over(err)
	}()
	for b := range full {
		if _, err := dst.Write(b); err != nil {
			go func() {
				free <- b[:cap(b)]
				for b := range full {
					free <- b[:cap(b)]
				}
			}()
			return err
		}
		free <- b[:cap(b)]
	}
	return end
}

// room waits for a free buffer, or for s to end.
func room(free <-chan []byte, s io.Reader, clk clock.Clock) ([]byte, error) {
	select {
	case b := <-free:
		return b, nil
	default:
	}
	t := clk.NewTicker(probeEvery)
	defer t.Stop()
	for {
		select {
		case b := <-free:
			return b, nil
		case <-t.C():
			if _, err := s.Read(nil); err != nil {
				return nil, err
			}
		}
	}
}
