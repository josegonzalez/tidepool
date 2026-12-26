package homesync

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

// The agent runs the Engine in a worker process of its own binary,
// started as the home's owner, and talks to it over the worker's stdin
// and stdout, one JSON message a line: it sends the Job, the worker
// asks for presigned URLs (which the agent gets from the control server
// with its certificate, which the worker can't read), and the worker
// ends with its result.

// maxWorkerLine bounds one line of the worker protocol: a batch of
// presigned URLs.
const maxWorkerLine = 4 << 20

// workerMessage is one line from the worker.
type workerMessage struct {
	Presign []Op    `json:"presign,omitempty"`
	Result  *Result `json:"result,omitempty"`
	Error   string  `json:"error,omitempty"`
	// Progress says that the job gets on, and asks for nothing.
	Progress bool `json:"progress,omitempty"`
}

// progressEvery is how often a worker says at most that it gets on.
const progressEvery = 10 * time.Second

// A worker may say maxProgress times at once that it gets on, as when the
// agent was slow to read, and then once each progressRefill. One that says
// it more often isn't the agent's own.
const (
	maxProgress    = 100
	progressRefill = time.Second
)

// maxWorkerError bounds what Drive's errors say, which goes into the
// agent's log and can hold anything the worker said.
const maxWorkerError = 2 << 10

// agentMessage is one line to the worker after the Job: the answer to a
// presign.
type agentMessage struct {
	Signed []Signed `json:"signed,omitempty"`
	Error  string   `json:"error,omitempty"`
}

// errWorker is a failure the worker reported.
type errWorker struct{ msg string }

func (e errWorker) Error() string { return e.msg }

// Serve is the worker: it reads a Job from in, runs it with an Engine
// whose Broker asks over out and reads the answer from in, and writes
// the result. It returns 0 when the job succeeded and 1 when it didn't.
func Serve(ctx context.Context, in io.Reader, out io.Writer, newEngine func(Job, Broker) *Engine) int {
	r := bufio.NewReaderSize(in, 64<<10)
	w := &lineWriter{w: out}
	var job Job
	line, err := readLine(r)
	if err == nil {
		err = json.Unmarshal(line, &job)
	}
	if err != nil {
		_ = w.write(workerMessage{Error: "homesync: reading the job: " + err.Error()})
		return 1
	}
	broker := BrokerFunc(func(ctx context.Context, ops []Op) ([]Signed, error) {
		if err := w.write(workerMessage{Presign: ops}); err != nil {
			return nil, err
		}
		line, err := readLine(r)
		if err != nil {
			return nil, fmt.Errorf("homesync: reading presigned URLs: %w", err)
		}
		var m agentMessage
		if err := json.Unmarshal(line, &m); err != nil {
			return nil, fmt.Errorf("homesync: reading presigned URLs: %w", err)
		}
		if m.Error != "" {
			return nil, errors.New(m.Error)
		}
		return m.Signed, nil
	})
	if newEngine == nil {
		newEngine = func(j Job, b Broker) *Engine { return &Engine{Job: j, Broker: b} }
	}
	e := newEngine(job, broker)
	if job.Progress {
		e.Progress = sometimes(e.Now, func() { _ = w.write(workerMessage{Progress: true}) })
	}
	res, err := e.Run(ctx)
	if err != nil {
		_ = w.write(workerMessage{Error: err.Error()})
		return 1
	}
	if err := w.write(workerMessage{Result: &res}); err != nil {
		return 1
	}
	return 0
}

// sometimes returns a function that calls f, at most every progressEvery
// by now (time.Now when nil), however often it is called itself.
func sometimes(now func() time.Time, f func()) func() {
	if now == nil {
		now = time.Now
	}
	var mu sync.Mutex
	last := now()
	return func() {
		mu.Lock()
		at := now()
		due := at.Sub(last) >= progressEvery
		if due {
			last = at
		}
		mu.Unlock()
		if due {
			f()
		}
	}
}

// Drive is the agent's side: it sends job to the worker's stdin, w,
// answers its presigns with broker, and returns its result, read from
// its stdout, r. Its error is cut to maxWorkerError.
func Drive(ctx context.Context, job Job, w io.Writer, r io.Reader, broker Broker) (Result, error) {
	res, err := drive(ctx, job, w, r, broker)
	if err != nil {
		if msg := err.Error(); len(msg) > maxWorkerError {
			err = errWorker{msg: strings.ToValidUTF8(msg[:maxWorkerError], "")}
		}
	}
	return res, err
}

// drive is Drive with its errors whole.
func drive(ctx context.Context, job Job, w io.Writer, r io.Reader, broker Broker) (Result, error) {
	lw := &lineWriter{w: w}
	job.Progress = job.OnProgress != nil
	gotOn := func() {
		if job.OnProgress != nil {
			job.OnProgress()
		}
	}
	if err := lw.write(job); err != nil {
		return Result{}, fmt.Errorf("homesync: starting the worker: %w", err)
	}
	br := bufio.NewReaderSize(r, 64<<10)
	said := newAllowance(job.Now)
	for {
		line, err := readLine(br)
		if err != nil {
			return Result{}, fmt.Errorf("homesync: the worker ended without a result: %w", err)
		}
		var m workerMessage
		if err := json.Unmarshal(line, &m); err != nil {
			return Result{}, fmt.Errorf("homesync: the worker's answer isn't valid: %w", err)
		}
		if m.Progress && !said.take() {
			return Result{}, errors.New("homesync: the worker says too often that it gets on")
		}
		gotOn()
		switch {
		case m.Progress:
			continue
		case m.Result != nil:
			return *m.Result, nil
		case m.Error != "":
			return Result{}, errWorker{msg: m.Error}
		}
		var a agentMessage
		signed, err := broker.Presign(ctx, m.Presign)
		if err != nil {
			a.Error = err.Error()
		} else {
			a.Signed = signed
		}
		if err := lw.write(a); err != nil {
			return Result{}, fmt.Errorf("homesync: answering the worker: %w", err)
		}
		// The wait for the control server's answer wasn't the worker's.
		gotOn()
	}
}

// allowance is what a worker may still say of its progress.
type allowance struct {
	now  func() time.Time
	left int
	at   time.Time
}

// newAllowance is a full allowance by now, time.Now when nil.
func newAllowance(now func() time.Time) *allowance {
	if now == nil {
		now = time.Now
	}
	return &allowance{now: now, left: maxProgress, at: now()}
}

// take uses one up, and reports whether there was one.
func (a *allowance) take() bool {
	if n := a.now().Sub(a.at) / progressRefill; n > 0 {
		a.left = int(min(maxProgress, time.Duration(a.left)+n))
		a.at = a.at.Add(n * progressRefill)
	}
	if a.left == 0 {
		return false
	}
	a.left--
	return true
}

// readLine reads one line, at most maxWorkerLine bytes.
func readLine(r *bufio.Reader) ([]byte, error) {
	var out []byte
	for {
		part, isPrefix, err := r.ReadLine()
		if err != nil {
			return nil, err
		}
		out = append(out, part...)
		if len(out) > maxWorkerLine {
			return nil, errors.New("homesync: a line of the worker protocol is too long")
		}
		if !isPrefix {
			return out, nil
		}
	}
}

// lineWriter writes JSON lines.
type lineWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lineWriter) write(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err = l.w.Write(append(b, '\n'))
	return err
}
