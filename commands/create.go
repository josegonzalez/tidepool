package commands

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/events"
)

// CreateCommand creates a server.
type CreateCommand struct {
	apiCommand
	template    string
	region      string
	pause       string
	dataSize    string
	dataSnap    string
	noWait      bool
	queue       bool
	waitTimeout time.Duration

	// clock times the wait; the real clock when nil.
	clock clock.Clock
}

// Name returns the command's name.
func (c *CreateCommand) Name() string { return "create" }

// Synopsis returns a one-line description of the command.
func (c *CreateCommand) Synopsis() string { return "Create a server" }

// Help returns the command's help text.
func (c *CreateCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *CreateCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Create a server with a generated name from your only template", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())},
		{Description: "Create brave-otter from go-dev in nyc3", Command: fmt.Sprintf("%s %s brave-otter --template go-dev --region nyc3", c.AppName(), c.Name())},
		{Description: "Create brave-otter with a 100G data volume", Command: fmt.Sprintf("%s %s brave-otter --data-size 100G", c.AppName(), c.Name())},
		{Description: "Create a server without waiting for it", Command: fmt.Sprintf("%s %s --no-wait", c.AppName(), c.Name())},
		{Description: "Queue a server while its template's provider is degraded", Command: fmt.Sprintf("%s %s --queue --no-wait", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *CreateCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "name", Description: "the server's name; generated when left out", Optional: true, Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *CreateCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.template, "template", "", "the template's name or id; may be left out when you may use only one")
	f.StringVar(&c.region, "region", "", "the region; the template's first when left out")
	f.StringVar(&c.pause, "pause", "", "pause the new server's idle and lifetime timers for this long, such as 4h")
	f.StringVar(&c.dataSize, "data-size", "", "the size of a new data volume, such as 100G; the template's when left out, and a kept one keeps its size")
	f.StringVar(&c.dataSnap, "data-snapshot", "", "restore a new data volume from one of your data volume snapshots, by id, as tidepool snapshots list shows it")
	f.BoolVar(&c.noWait, "no-wait", false, "return once the server is created, without following it until it is running")
	f.BoolVar(&c.queue, "queue", false, "when the template's provider is degraded, queue the server to be made once it recovers rather than refusing")
	f.DurationVar(&c.waitTimeout, "wait-timeout", 15*time.Minute, "how long to follow the server until it is running")
	return f
}

// Run runs the command.
func (c *CreateCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		body := gen.VMCreate{}
		if name := arguments["name"].StringValue(); name != "" {
			body.Name = &name
		}
		if c.template != "" {
			body.Template = &c.template
		}
		if c.region != "" {
			body.Region = &c.region
		}
		if c.pause != "" {
			body.Pause = &c.pause
		}
		if c.dataSize != "" {
			body.DataSize = &c.dataSize
		}
		if c.dataSnap != "" {
			body.DataSnapshot = &c.dataSnap
		}
		if c.queue {
			body.Queue = &c.queue
		}
		var out gen.VMAction
		if err := c.call(http.MethodPost, "/api/vms", body, &out); err != nil {
			return err
		}
		c.quotaWarnings(out.Warnings)
		v := out.Vm
		if !c.noWait {
			var err error
			if v, err = c.follow(v); err != nil {
				return err
			}
		}
		if c.IsJSON() {
			return c.OutputJSON(v)
		}
		c.Success(fmt.Sprintf("Created server %s (%s), %s", v.Name, v.Id, v.State))
		return nil
	})
}

// errWaitTimeout ends a wait that ran out of --wait-timeout.
var errWaitTimeout = errors.New("the wait timed out")

const (
	// firstRetry is how long create waits before opening a stream again,
	// unless the server's retry field says otherwise.
	firstRetry = 3 * time.Second
	// maxRetry caps the wait, which doubles each time a stream fails
	// without sending an event.
	maxRetry = 30 * time.Second
	// readTimeout is how long a stream may send nothing, not even a
	// heartbeat, before create takes it for half-open and opens another.
	readTimeout = 3 * events.DefaultHeartbeat
)

// follower follows a server's stream for create.
type follower struct {
	c   *CreateCommand
	clk clock.Clock
	v   gen.VM
	id  string
	// printed holds the ids of the progress lines printed.
	printed map[int64]bool
	// last is the id of the last event read, which a stream opened again
	// starts after; empty until a stream sends one, and after a failed
	// catch-up, so the next stream catches up again.
	last string
	// retry is the server's retry, or firstRetry.
	retry time.Duration
	// delivered reports whether the last stream sent an event.
	delivered bool
}

// follow prints the server's progress log as its stream (PRD §13.11)
// carries it, unless --quiet or --json, until the server is running.
// It fails when the server failed, was stopped or is being terminated
// first, or --wait-timeout runs out. A stream that ends, is refused as
// busy or unavailable, or can't be reached is opened again after the
// last event it sent, after a wait that starts at the server's retry and
// doubles up to maxRetry until a stream sends events; one that starts
// with a reset, and the first one, read the server and its log again,
// printing only the lines not printed yet.
func (c *CreateCommand) follow(v gen.VM) (gen.VM, error) {
	clk := c.clock
	if clk == nil {
		clk = clock.New()
	}
	// The command's context, so an interrupt still ends the wait.
	ctx, cancel := context.WithCancelCause(c.commandContext())
	defer cancel(nil)
	timer := clk.AfterFunc(c.waitTimeout, func() { cancel(errWaitTimeout) })
	defer timer.Stop()

	f := &follower{c: c, clk: clk, v: v, id: v.Id, printed: map[int64]bool{}, retry: firstRetry}
	if done, err := f.done(); done {
		return f.v, err
	}
	// The read deadline drops the open stream; each read pushes it back.
	var mu sync.Mutex
	drop := context.CancelFunc(func() {})
	deadline := clk.AfterFunc(readTimeout, func() {
		mu.Lock()
		defer mu.Unlock()
		drop()
	})
	defer deadline.Stop()
	var delay time.Duration
	for {
		sctx, scancel := context.WithCancel(ctx)
		mu.Lock()
		drop = scancel
		mu.Unlock()
		deadline.Reset(readTimeout)
		done, err := f.stream(sctx, deadline)
		scancel()
		switch {
		case done:
			return f.v, err
		case ctx.Err() != nil:
			return f.v, f.failed(ctx, ctx.Err())
		case err != nil && !retryable(err):
			return f.v, err
		}
		if delay == 0 || f.delivered {
			delay = f.retry
		} else {
			delay = min(2*delay, maxRetry)
		}
		// Armed again for the next stream, also after it fired.
		deadline.Reset(readTimeout)
		wait := clk.NewTimer(delay)
		select {
		case <-wait.C():
		case <-ctx.Done():
			wait.Stop()
			return f.v, f.failed(ctx, ctx.Err())
		}
	}
}

// stream opens the server's stream and handles its events. It returns
// true when the wait is over, with its error, and otherwise the error
// that ended the stream, nil when it just ended, for follow to open
// another or fail.
func (f *follower) stream(ctx context.Context, deadline clock.Timer) (bool, error) {
	f.delivered = false
	path := "/api/vms/" + url.PathEscape(f.id) + "/stream"
	if f.last != "" {
		path += "?after=" + url.QueryEscape(f.last)
	}
	resp, err := f.c.send(ctx, http.MethodGet, path, nil, eventStream)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if ct := resp.Header.Get("Content-Type"); !isEventStream(ct) {
		return true, command.NewUserError(fmt.Sprintf("the server answered with %q rather than an event stream", ct),
			"Check --server names a Tidepool server.")
	}
	if f.last == "" {
		if done, err := f.catchUp(ctx); done || err != nil {
			return done, err
		}
	}
	r := bufio.NewReader(&deadlineReader{r: resp.Body, t: deadline})
	for {
		ev, err := readEvent(r)
		if err != nil {
			// Ended, dropped or half-open: follow opens another, unless
			// the wait is over.
			return false, nil
		}
		f.delivered = true
		if ev.retry > 0 {
			f.retry = ev.retry
		}
		if ev.id != "" {
			f.last = ev.id
		}
		switch ev.typ {
		case "reset":
			if done, err := f.catchUp(ctx); done || err != nil {
				return done, err
			}
		case "progress":
			var e gen.VMEvent
			if json.Unmarshal([]byte(ev.data), &e) == nil {
				f.print(e)
			}
		case "state":
			var v gen.VM
			if json.Unmarshal([]byte(ev.data), &v) == nil {
				f.v = v
			}
			if done, err := f.done(); done {
				return true, err
			}
		}
	}
}

// isEventStream reports whether the Content-Type ct is an event stream.
func isEventStream(ct string) bool {
	mt, _, err := mime.ParseMediaType(ct)
	return err == nil && mt == eventStream
}

// retryable reports whether a failure to follow a stream may pass: the
// server can't be reached or its answer was cut off, or it refused the
// stream as busy (429) or unavailable (502, 503, 504). Others, such as
// 401, 403 and 404, end the wait.
func retryable(err error) bool {
	if _, ok := errors.AsType[*netError](err); ok {
		return true
	}
	s, ok := errors.AsType[*apiStatus](err)
	if !ok {
		return false
	}
	switch s.Status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// deadlineReader pushes the read deadline t back by readTimeout each time
// a read returns data.
type deadlineReader struct {
	r io.Reader
	t clock.Timer
}

func (d *deadlineReader) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	if n > 0 {
		d.t.Reset(readTimeout)
	}
	return n, err
}

// catchUp reads the server and its progress log, prints the lines not
// printed yet, and reports whether the server is done waiting for. When
// a read fails it returns the error and forgets the last event, so the
// next stream catches up again.
func (f *follower) catchUp(ctx context.Context) (bool, error) {
	// The server first, so the log read after it has every line up to
	// the state it is in.
	var v gen.VM
	var evs gen.VMEventList
	if err := f.c.callContext(ctx, http.MethodGet, "/api/vms/"+url.PathEscape(f.id), nil, &v); err != nil {
		f.last = ""
		return false, err
	}
	if err := f.c.callContext(ctx, http.MethodGet, "/api/vms/"+url.PathEscape(f.id)+"/events", nil, &evs); err != nil {
		f.last = ""
		return false, err
	}
	for _, e := range evs.Items {
		f.print(e)
	}
	f.v = v
	return f.done()
}

// print prints a progress line, in local time, unless it was printed
// already or --quiet or --json asks for none. Lines are told apart by
// id rather than by order, since a stream may carry a line after one
// with a higher id.
func (f *follower) print(e gen.VMEvent) {
	if f.printed[e.Id] {
		return
	}
	f.printed[e.Id] = true
	if f.c.IsQuiet() || f.c.IsJSON() {
		return
	}
	text := e.Detail
	if text == "" {
		text = e.Kind
	}
	if e.Step != nil && e.Status != nil {
		text = string(*e.Step) + " " + string(*e.Status)
		if e.Detail != "" {
			text += ": " + e.Detail
		}
	}
	f.c.Ui.Info(e.At.Local().Format("15:04:05") + "  " + text)
}

// done reports whether the server is done waiting for: running, or a
// state it won't reach running from on its own, which fails the wait.
func (f *follower) done() (bool, error) {
	v := f.v
	hint := fmt.Sprintf("See its progress log with `tidepool info %s --events`.", v.Id)
	switch v.State {
	case gen.VMState("running"):
		return true, nil
	case gen.VMState("failed"):
		return true, command.NewUserError(fmt.Sprintf("server %s failed: %s", v.Name, stringValue(v.Error)), hint)
	case gen.VMState("stopping"), gen.VMState("stopped"):
		return true, command.NewUserError(fmt.Sprintf("server %s was stopped before it was running", v.Name), hint)
	case gen.VMState("terminating"), gen.VMState("terminated"):
		return true, command.NewUserError(fmt.Sprintf("server %s was terminated before it was running", v.Name), hint)
	}
	return false, nil
}

// failed returns the error a wait ends with when err broke it: running
// out of --wait-timeout says so, and anything else is err.
func (f *follower) failed(ctx context.Context, err error) error {
	if errors.Is(context.Cause(ctx), errWaitTimeout) {
		return command.NewUserError(fmt.Sprintf("server %s is still %s after %s", f.v.Name, f.v.State, f.c.waitTimeout),
			fmt.Sprintf("Check on it with `tidepool info %s`.", f.v.Id))
	}
	return err
}

// sseEvent is one Server-Sent Event, with the retry field sent with it
// or before it.
type sseEvent struct {
	id, typ, data string
	retry         time.Duration
}

// readEvent reads the next event from a stream, skipping comments.
func readEvent(r *bufio.Reader) (sseEvent, error) {
	var ev sseEvent
	var data []string
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return sseEvent{}, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if ev.typ == "" && len(data) == 0 {
				continue
			}
			ev.data = strings.Join(data, "\n")
			return ev, nil
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "id":
			ev.id = value
		case "event":
			ev.typ = value
		case "data":
			data = append(data, value)
		case "retry":
			if ms, err := strconv.Atoi(value); err == nil && ms > 0 {
				ev.retry = time.Duration(ms) * time.Millisecond
			}
		}
	}
}
