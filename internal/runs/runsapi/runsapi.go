// Package runsapi serves non-interactive jobs (PRD §7.31, §13.9) under
// /api/jobs: starting, listing, reading and canceling them, their output
// as a stream, and their artifacts. A user acts on their own jobs and an
// admin on every job; a job the caller can't see answers 404, as one
// that doesn't exist does. An API token limited to servers sees none and
// can't start one.
package runsapi

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/runs"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

const (
	// MaxBody caps a start's body.
	MaxBody = 16 << 10
	// MaxStreams is how many output streams a user may have open.
	MaxStreams = 16
	// Chunk is the most output one event carries.
	Chunk = 32 << 10

	defaultLimit = 50
	maxLimit     = 200
)

// Options configures the routes.
type Options struct {
	// Service is jobs. Required.
	Service *runs.Service
	// Permissions returns a user's effective permissions, for the
	// templates a developer may use. Required.
	Permissions vmsapi.PermsFunc
	// ClientIP returns a request's client address. Required.
	ClientIP func(r *http.Request) string
	// Clock times the streams' heartbeats.
	Clock clock.Clock
	// Heartbeat replaces events.DefaultHeartbeat.
	Heartbeat time.Duration
}

// Routes are the job API's two mounts, which share the count of open
// streams.
type Routes struct {
	o   Options
	svc *runs.Service

	mu      sync.Mutex
	streams map[string]int
}

// New returns the routes.
func New(o Options) *Routes {
	if o.Clock == nil {
		o.Clock = clock.New()
	}
	if o.Heartbeat <= 0 {
		o.Heartbeat = events.DefaultHeartbeat
	}
	return &Routes{o: o, svc: o.Service, streams: map[string]int{}}
}

// Mount adds the ordinary routes, for server.Options.Mount. They rely on
// auth.Service.Middleware for sign-in and the route policy for the token
// scopes.
func (a *Routes) Mount(r chi.Router) {
	r.Get("/api/jobs", a.list)
	r.Post("/api/jobs", a.start)
	r.Get("/api/jobs/{id}", a.get)
	r.Post("/api/jobs/{id}/cancel", a.cancel)
}

// MountStreams adds the long-lived routes, for
// server.Options.MountStreams: the output stream and the artifacts
// download, which may outlast a request's timeout.
func (a *Routes) MountStreams(r chi.Router) {
	r.Get("/api/jobs/{id}/output", a.output)
	r.Get("/api/jobs/{id}/artifacts", a.artifacts)
}

// Sees reports whether the principal may see and act on the job: the
// user who started it, or an admin acting as one, but not through a
// token limited to servers.
func Sees(p *auth.Principal, j runs.Job) bool {
	return vmsapi.CanCreate(p) && (p.ActsAsAdmin() || j.UserID == p.User.ID)
}

// Visible returns the job with the id when the principal sees it, and
// runs.ErrNotFound when it doesn't.
func Visible(ctx context.Context, svc *runs.Service, p *auth.Principal, id string) (runs.Job, error) {
	j, err := svc.Get(ctx, id)
	if err != nil {
		return runs.Job{}, err
	}
	if !Sees(p, j) {
		return runs.Job{}, runs.ErrNotFound
	}
	return j, nil
}

// Narrow limits f to the jobs the principal sees, and reports whether
// it sees any.
func Narrow(p *auth.Principal, f *runs.Filter) bool {
	if !p.ActsAsAdmin() {
		f.UserID = p.User.ID
	}
	return vmsapi.CanCreate(p)
}

func invalid(w http.ResponseWriter, field, problem string) {
	server.WriteJSON(w, http.StatusBadRequest, gen.Error{Error: gen.ErrorBody{Code: "bad_request",
		Message: "The " + field + " is not valid: " + problem + ".", Details: &map[string]any{"field": field}}})
}

// WriteErr answers err with its status and code.
func WriteErr(w http.ResponseWriter, err error) {
	if ie, ok := errors.AsType[*runs.InvalidError](err); ok {
		invalid(w, ie.Field, ie.Problem)
		return
	}
	switch {
	case errors.Is(err, runs.ErrNotFound):
		server.WriteError(w, http.StatusNotFound, "not_found", "No such object.")
	case errors.Is(err, runs.ErrNoArtifacts):
		server.WriteError(w, http.StatusNotFound, "not_found", "The job has no artifacts to download.")
	case errors.Is(err, runs.ErrFinished):
		server.WriteError(w, http.StatusConflict, "conflict", "The job has ended.")
	case errors.Is(err, vmsapi.ErrCreateLimited):
		server.WriteError(w, http.StatusForbidden, "forbidden", "A token limited to servers can't start a job.")
	default:
		vmsapi.WriteErr(w, err)
	}
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func optionalTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// JobJSON is a job as the API shows it.
func JobJSON(j runs.Job) gen.RunJob {
	out := gen.RunJob{Id: j.ID, State: gen.RunJobState(j.State), Command: j.Command, OwnerId: j.UserID, Owner: j.Username,
		VmId: j.VMID, VmName: j.VMName, TemplateId: j.TemplateID, Template: j.TemplateName, ArtifactPath: optional(j.ArtifactPath),
		KeepOnFailure: j.KeepOnFailure, MaxRuntime: config.FormatDuration(j.MaxRuntime), Error: optional(j.Error),
		ExitCode: j.ExitCode, Signal: optional(j.Signal), CancelRequested: j.CancelRequested, ServerKept: j.ServerKept,
		KeepRefused: optional(j.KeepRefused),
		OutputBytes: j.OutputBytes, OutputTruncated: j.OutputTruncated, OutputExpired: j.OutputExpired,
		Artifacts: gen.RunJobArtifacts{State: gen.RunJobArtifactsState(j.Artifacts.State), Bytes: j.Artifacts.Bytes,
			Files: j.Artifacts.Files, Error: optional(j.Artifacts.Error)},
		CreatedAt: j.CreatedAt, StartedAt: optionalTime(j.StartedAt), EndedAt: optionalTime(j.EndedAt),
		KeepUntil: optionalTime(j.KeepUntil)}
	if len(j.Warnings) > 0 {
		out.Warnings = &j.Warnings
	}
	return out
}

// DetailJSON is one job as the API shows it, with its sessions and the
// files of its artifacts.
func DetailJSON(ctx context.Context, svc *runs.Service, j runs.Job) (gen.RunJob, error) {
	out := JobJSON(j)
	sessions := j.Sessions
	if sessions == nil {
		sessions = []string{}
	}
	out.Sessions = &sessions
	files, err := svc.Files(ctx, j.ID)
	if err != nil {
		return gen.RunJob{}, err
	}
	list := make([]gen.RunJobFile, len(files))
	for i, f := range files {
		list[i] = gen.RunJobFile{Path: f.Path, Size: f.Size}
	}
	out.Artifacts.List = &list
	return out, nil
}

func (a *Routes) visible(r *http.Request) (runs.Job, error) {
	return Visible(r.Context(), a.svc, auth.FromContext(r.Context()), chi.URLParam(r, "id"))
}

func (a *Routes) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p := auth.FromContext(r.Context())
	f := runs.Filter{Owner: q.Get("owner"), State: runs.State(q.Get("state")), Limit: defaultLimit}
	if f.State != "" && !f.State.Valid() {
		invalid(w, "state", "must be a job state")
		return
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxLimit {
			invalid(w, "limit", "must be a number from 1 to 200")
			return
		}
		f.Limit = n
	}
	if c := q.Get("cursor"); c != "" {
		b, err := base64.RawURLEncoding.DecodeString(c)
		n, cerr := strconv.ParseInt(string(b), 10, 64)
		if err != nil || cerr != nil || n < 1 {
			invalid(w, "cursor", "is not a cursor this endpoint gave")
			return
		}
		f.Before = n
	}
	page := gen.RunJobPage{Items: []gen.RunJob{}}
	if !Narrow(p, &f) {
		server.WriteJSON(w, http.StatusOK, page)
		return
	}
	limit := f.Limit
	f.Limit++
	list, err := a.svc.List(r.Context(), f)
	if err != nil {
		WriteErr(w, err)
		return
	}
	if len(list) > limit {
		next := base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(list[limit-1].Seq, 10)))
		page.NextCursor = &next
		list = list[:limit]
	}
	for _, j := range list {
		page.Items = append(page.Items, JobJSON(j))
	}
	server.WriteJSON(w, http.StatusOK, page)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (a *Routes) start(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	var body gen.RunJobStart
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	c, err := vmsapi.CreatorFor(r.Context(), p, a.o.Permissions)
	if err != nil {
		WriteErr(w, err)
		return
	}
	j, err := a.svc.Start(r.Context(), c, runs.StartRequest{Template: deref(body.Template), Region: deref(body.Region),
		Command: body.Command, ArtifactPath: deref(body.ArtifactPath),
		KeepOnFailure: body.KeepOnFailure != nil && *body.KeepOnFailure, ClientIP: a.o.ClientIP(r)})
	if err != nil {
		WriteErr(w, err)
		return
	}
	// A job that just started has no sessions or files to read.
	server.WriteJSON(w, http.StatusAccepted, JobJSON(j))
}

func (a *Routes) detail(w http.ResponseWriter, r *http.Request, status int, j runs.Job) {
	out, err := DetailJSON(r.Context(), a.svc, j)
	if err != nil {
		WriteErr(w, err)
		return
	}
	server.WriteJSON(w, status, out)
}

func (a *Routes) get(w http.ResponseWriter, r *http.Request) {
	j, err := a.visible(r)
	if err != nil {
		WriteErr(w, err)
		return
	}
	a.detail(w, r, http.StatusOK, j)
}

func (a *Routes) cancel(w http.ResponseWriter, r *http.Request) {
	j, err := a.visible(r)
	if err == nil {
		j, err = a.svc.Cancel(r.Context(), j.ID)
	}
	if err != nil {
		WriteErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusAccepted, JobJSON(j))
}

func (a *Routes) artifacts(w http.ResponseWriter, r *http.Request) {
	j, err := a.visible(r)
	if err != nil {
		WriteErr(w, err)
		return
	}
	rc, size, err := a.svc.OpenArtifacts(r.Context(), j.ID)
	if err != nil {
		WriteErr(w, err)
		return
	}
	defer func() { _ = rc.Close() }()
	if err := a.svc.AuditDownload(r.Context(), j); err != nil {
		WriteErr(w, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/gzip")
	h.Set("Content-Length", strconv.FormatInt(size, 10))
	h.Set("Content-Disposition", `attachment; filename="job-`+j.ID+`-artifacts.tar.gz"`)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

// acquire takes one of the user's streams, and reports whether there
// was one.
func (a *Routes) acquire(user string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.streams[user] >= MaxStreams {
		return false
	}
	a.streams[user]++
	return true
}

func (a *Routes) release(user string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.streams[user]--; a.streams[user] <= 0 {
		delete(a.streams, user)
	}
}

func writeEvent(w *bufio.Writer, id, typ string, v any) {
	data, _ := json.Marshal(v)
	if id != "" {
		_, _ = w.WriteString("id: " + id + "\n")
	}
	_, _ = w.WriteString("event: " + typ + "\ndata: ")
	_, _ = w.Write(data)
	_, _ = w.WriteString("\n\n")
}

// output streams the job's output as Server-Sent Events: what is kept
// from the offset the client names, then the rest as it arrives, with
// the job at each change of its state, and an end event once the job
// ended and its output was sent. It ends when the service stops, so a
// shutdown doesn't wait for its readers.
func (a *Routes) output(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	j, err := a.visible(r)
	if err != nil {
		WriteErr(w, err)
		return
	}
	last := r.Header.Get("Last-Event-ID")
	if last == "" {
		last = r.URL.Query().Get("offset")
	}
	var offset int64
	if last != "" {
		if offset, err = strconv.ParseInt(last, 10, 64); err != nil || offset < 0 {
			invalid(w, "offset", "must be an offset this stream gave")
			return
		}
	}
	if !a.acquire(p.User.ID) {
		w.Header().Set("Retry-After", strconv.Itoa(events.RetryMillis/1000))
		server.WriteError(w, http.StatusTooManyRequests, events.CodeTooManyStreams, "Too many open streams; close some and try again.")
		return
	}
	defer a.release(p.User.ID)

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	bw := bufio.NewWriter(w)
	window := 3 * a.o.Heartbeat
	flush := func() error {
		// The deadline is on the socket, so it is real time: a client
		// that stops reading is dropped.
		if err := rc.SetWriteDeadline(time.Now().Add(window)); err != nil && !errors.Is(err, http.ErrNotSupported) {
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
	_, _ = io.WriteString(bw, "retry: "+strconv.Itoa(events.RetryMillis)+"\n\n")

	beat := a.o.Clock.NewTicker(a.o.Heartbeat)
	defer beat.Stop()
	ctx := r.Context()
	var state runs.State
	for {
		// The watch comes before the read, so a change between the read
		// and the wait isn't missed.
		watch := a.svc.Watch(j.ID)
		if j, err = a.svc.Get(ctx, j.ID); err != nil {
			return
		}
		if j.State != state {
			state = j.State
			writeEvent(bw, "", "state", JobJSON(j))
		}
		for {
			data, err := a.svc.ReadOutput(j.ID, offset, Chunk)
			if err != nil || len(data) == 0 {
				break
			}
			offset += int64(len(data))
			writeEvent(bw, strconv.FormatInt(offset, 10), "output", gen.RunJobOutput{Offset: offset, Data: data})
			if flush() != nil {
				return
			}
		}
		if j.State.Final() {
			writeEvent(bw, "", "end", JobJSON(j))
			_ = flush()
			return
		}
		if flush() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-a.svc.Done():
			return
		case <-watch:
		case <-beat.C():
			_, _ = io.WriteString(bw, ": heartbeat\n\n")
		}
	}
}
