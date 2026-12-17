package events

import (
	"bufio"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// RetryMillis is the reconnection delay streams ask browsers for, in
// milliseconds.
const RetryMillis = 3000

// ResetEvent is the SSE event a stream sends first when it can't replay
// the events after the client's Last-Event-ID: the client missed some, and
// should reload what it shows. Its data is "{}".
const ResetEvent = "reset"

// AfterParam is the query parameter a stream reads the last event ID from
// when the request has no Last-Event-ID header: a page passes the hub's
// Cursor in it, so a stream it opens starts where the page's data ended.
const AfterParam = "after"

// The codes Serve refuses a stream with, for StreamOptions.Error.
const (
	// CodeUnavailable: the hub is closed, as the server shuts down (503).
	CodeUnavailable = "unavailable"
	// CodeBusy: the server has Options.MaxStreams open (503).
	CodeBusy = "busy"
	// CodeTooManyStreams: the stream's key has Options.MaxStreamsPerKey
	// open (429).
	CodeTooManyStreams = "too_many_streams"
)

// StreamOptions configures Serve.
type StreamOptions struct {
	// Filter selects the events the client gets; nil means all.
	Filter func(Event) bool
	// Render returns an event's SSE data, which may span lines. An
	// event it returns an error for is skipped.
	Render func(Event) ([]byte, error)
	// Key names whose share of the open streams this one uses, such as
	// the signed-in user or the client address; at most
	// Options.MaxStreamsPerKey streams share a key.
	Key string
	// Error answers a stream Serve refuses, with the HTTP status, one of
	// the Code constants and a message. Nil answers in plain text.
	Error func(w http.ResponseWriter, r *http.Request, status int, code, message string)
}

// Serve streams the hub's events to the client as Server-Sent Events
// until the client goes away, the subscription is dropped (the client
// fell behind; it reconnects and resumes), the stream reaches
// Options.MaxLifetime (the client reconnects, and is checked again), a
// write to the client doesn't finish within three heartbeats, or the hub
// closes. It resumes after the request's Last-Event-ID header, or its
// after query parameter, and writes a comment every heartbeat while there
// is nothing to send. A HEAD request gets the headers alone.
//
// Mount it with the server's MountStreams, which has no request timeout.
func (h *Hub) Serve(w http.ResponseWriter, r *http.Request, o StreamOptions) {
	refuse := o.Error
	if refuse == nil {
		refuse = func(w http.ResponseWriter, _ *http.Request, status int, _, message string) {
			http.Error(w, message, status)
		}
	}
	hdr := w.Header()
	if r.Method == http.MethodHead {
		setStreamHeaders(hdr)
		w.WriteHeader(http.StatusOK)
		return
	}
	if code := h.acquire(o.Key); code != "" {
		status, message := http.StatusServiceUnavailable, "The server has too many open streams; try again later."
		switch code {
		case CodeUnavailable:
			message = "The server is shutting down."
		case CodeTooManyStreams:
			status, message = http.StatusTooManyRequests, "Too many open streams; close some and try again."
		}
		hdr.Set("Retry-After", strconv.Itoa(RetryMillis/1000))
		refuse(w, r, status, code, message)
		return
	}
	defer h.release(o.Key)
	last := r.Header.Get("Last-Event-ID")
	if last == "" {
		last = r.URL.Query().Get(AfterParam)
	}
	sub, err := h.Subscribe(SubscribeOptions{LastEventID: last, Filter: o.Filter})
	if err != nil {
		refuse(w, r, http.StatusServiceUnavailable, CodeUnavailable, "The server is shutting down.")
		return
	}
	defer sub.Close()

	setStreamHeaders(hdr)
	w.WriteHeader(http.StatusOK)

	rc := http.NewResponseController(w)
	bw := bufio.NewWriter(w)
	// A client that stops reading fills the connection's buffers; the
	// write deadline drops it instead of letting it hold the stream and
	// the server's shutdown. The deadline is on the socket, so it is
	// real time.
	writeWindow := 3 * h.heartbeat
	flush := func() error {
		if err := rc.SetWriteDeadline(time.Now().Add(writeWindow)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		if err := bw.Flush(); err != nil {
			return err
		}
		if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		return nil
	}

	_, _ = io.WriteString(bw, "retry: "+strconv.Itoa(RetryMillis)+"\n\n")
	if sub.Reset() {
		writeEvent(bw, sub.Cursor(), ResetEvent, []byte("{}"))
	} else {
		// A comment, so the client knows the stream is open.
		_, _ = io.WriteString(bw, ": open\n\n")
	}
	if flush() != nil {
		return
	}

	beat := h.clock.NewTicker(h.heartbeat)
	defer beat.Stop()
	life := h.clock.NewTimer(h.maxLifetime)
	defer life.Stop()
	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sub.Done():
			return
		case <-life.C():
			return
		case <-beat.C():
			_, _ = io.WriteString(bw, ": heartbeat\n\n")
		case ev := <-sub.C():
			data, err := o.Render(ev)
			if err != nil {
				continue
			}
			writeEvent(bw, ev.ID, ev.Type, data)
		}
		if flush() != nil {
			return
		}
	}
}

// setStreamHeaders sets an event stream's response headers.
func setStreamHeaders(hdr http.Header) {
	hdr.Set("Content-Type", "text/event-stream")
	hdr.Set("Cache-Control", "no-store")
	// Ask reverse proxies such as nginx not to buffer the stream.
	hdr.Set("X-Accel-Buffering", "no")
}

// writeEvent writes one SSE event. Each line of data gets its own data
// field, so data with newlines arrives whole.
func writeEvent(w *bufio.Writer, id, typ string, data []byte) {
	_, _ = w.WriteString("id: " + id + "\n")
	_, _ = w.WriteString("event: " + typ + "\n")
	text := strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\r", "\n")
	for line := range strings.SplitSeq(text, "\n") {
		_, _ = w.WriteString("data: " + line + "\n")
	}
	_, _ = w.WriteString("\n")
}
