package ui

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/runs"
	"github.com/josegonzalez/tidepool/internal/runs/runsapi"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/visible"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// The jobs pages (PRD §7.31): /jobs lists the caller's non-interactive
// jobs, or for an admin everyone's, in the servers list's table style;
// /jobs/new starts one from a template; and a job's page shows its
// state, its output, which it follows while the job runs (static/jobs/jobs.js),
// its artifacts and the sessions that ran it, with a button to cancel
// it. The pages use the API's access rules.

// jobsPage is the jobs list's path.
const jobsPage = "/jobs"

const (
	// jobsPageSize is how many jobs a page of the list shows.
	jobsPageSize = 50
	// jobOutputShown is the most output a job's page renders: its end.
	jobOutputShown = 256 << 10
	// jobFilesShown is the most artifact files a job's page lists.
	jobFilesShown = 100
	// jobFormBody caps the new-job form.
	jobFormBody = 16 << 10
)

// jobBriefShown is how many bytes of a command the jobs list shows.
const jobBriefShown = 200

// jobView is a job as the pages show it.
type jobView struct {
	ID    string
	Short string
	Href  string
	// State is the state's class and StateLabel its words.
	State      string
	StateLabel string
	Command    string
	// Brief is the command as the list has it, and Shortened whether that is
	// only its start.
	Brief     string
	Shortened bool
	Owner     string
	Template  string
	Created   dateText
	// Took is how long the command ran, or has run.
	Took string
}

func jobStateLabel(s runs.State) string { return strings.ReplaceAll(string(s), "_", " ") }

func viewJob(j runs.Job, now time.Time) jobView {
	v := jobView{ID: j.ID, Short: j.ID[:8], Href: jobsPage + "/" + j.ID, State: string(j.State), StateLabel: jobStateLabel(j.State),
		Command: j.Command, Owner: j.Username, Template: j.TemplateName, Created: secondsOf(j.CreatedAt)}
	v.Brief, v.Shortened = visible.Head(j.Command, jobBriefShown)
	if !j.StartedAt.IsZero() {
		end := j.EndedAt
		if end.IsZero() {
			end = now
		}
		v.Took = span(end.Sub(j.StartedAt))
	}
	return v
}

// jobsListView is the jobs list.
type jobsListView struct {
	Jobs []jobView
	// Admin shows the whose-jobs filter, and All the owner column.
	Admin     bool
	All       bool
	WhoOpts   []option
	StateOpts []option
	Filtered  bool
	// MoreURL is the next page, or "" on the last one.
	MoreURL string
}

func (u *UI) jobsList(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	q := r.URL.Query()
	f := runs.Filter{State: runs.State(q.Get("state")), Limit: jobsPageSize + 1}
	if f.State != "" && !f.State.Valid() {
		f.State = ""
	}
	if before, err := strconv.ParseInt(q.Get("before"), 10, 64); err == nil && before > 0 {
		f.Before = before
	}
	v := &jobsListView{Admin: p.ActsAsAdmin(), Filtered: f.State != ""}
	v.All = v.Admin && q.Get("who") == activity.WhoAll
	var list []runs.Job
	if runsapi.Narrow(p, &f) {
		if !v.All {
			f.UserID = p.User.ID
		}
		var err error
		if list, err = u.jobs.List(r.Context(), f); err != nil {
			u.jobsFailed(w, r, err)
			return
		}
	}
	filters := url.Values{}
	if f.State != "" {
		filters.Set("state", string(f.State))
	}
	if v.All {
		filters.Set("who", activity.WhoAll)
	}
	now := u.clock.Now()
	for i, j := range list {
		if i == jobsPageSize {
			filters.Set("before", strconv.FormatInt(list[i-1].Seq, 10))
			v.MoreURL = jobsPage + "?" + filters.Encode()
			break
		}
		v.Jobs = append(v.Jobs, viewJob(j, now))
	}
	v.WhoOpts = []option{{Value: activity.WhoMine, Label: "Mine", Selected: !v.All}, {Value: activity.WhoAll, Label: "All", Selected: v.All}}
	v.StateOpts = []option{{Value: "", Label: "Any state", Selected: f.State == ""}}
	for _, s := range runs.States {
		label := jobStateLabel(s)
		v.StateOpts = append(v.StateOpts, option{Value: string(s), Label: strings.ToUpper(label[:1]) + label[1:], Selected: f.State == s})
	}
	u.renderPage(w, r, "jobs", pageData{Title: "Jobs", Nav: nav("Jobs"), Page: v})
}

// newJobView is the new-job form.
type newJobView struct {
	Templates []option
	// Regions are the picked template's regions, when it has more than
	// one: a job otherwise takes the template's first.
	Regions      []option
	Command      string
	ArtifactPath string
	Keep         bool
	// Blocked says why the caller can't start a job here.
	Blocked string
	Error   string
	// Field names the field the error is about.
	Field string
}

// newJobForm returns the form with the templates the caller may use.
func (u *UI) newJobForm(r *http.Request, template, region string) (*newJobView, error) {
	s, err := u.newServerForm(r, "", template, region)
	if err != nil {
		return nil, err
	}
	if len(s.Regions) < 2 {
		s.Regions = nil
	}
	return &newJobView{Templates: s.Templates, Regions: s.Regions, Blocked: strings.ReplaceAll(strings.ReplaceAll(s.Blocked,
		"create one", "start a job"), "to create a server", "to start one")}, nil
}

func (u *UI) newJobPage(w http.ResponseWriter, r *http.Request) {
	v, err := u.newJobForm(r, r.URL.Query().Get("template"), r.URL.Query().Get("region"))
	if err != nil {
		u.jobsFailed(w, r, err)
		return
	}
	u.renderPage(w, r, "job-new", pageData{Title: "Run a job", Nav: nav("Jobs"), Page: v})
}

// startError returns a refused start as the form shows it: the status,
// the field it is about and the message, or a 0 status for a failure it
// can't explain.
func startError(err error) (status int, field, msg string) {
	if ie, ok := errors.AsType[*runs.InvalidError](err); ok {
		return http.StatusBadRequest, ie.Field, "The " + strings.ReplaceAll(ie.Field, "_", " ") + " is not valid: " + ie.Problem + "."
	}
	if qe, ok := errors.AsType[*quotas.ExceededError](err); ok {
		return http.StatusConflict, "", "Over quota: " + qe.Message() + "."
	}
	if se, ok := errors.AsType[*vms.VolumeStateError](err); ok {
		return http.StatusConflict, "", "That isn't possible now: " + se.Problem + "."
	}
	switch {
	case errors.Is(err, vms.ErrNoTemplate):
		return http.StatusBadRequest, "template", "Choose a template."
	case errors.Is(err, vmsapi.ErrCreateLimited):
		return http.StatusForbidden, "", "An API token limited to servers can't start a job."
	case errors.Is(err, vms.ErrProviderDegraded):
		return http.StatusConflict, "template", "The template's provider is degraded. Try again later."
	}
	if ie, ok := errors.AsType[*vms.InvalidError](err); ok {
		return http.StatusBadRequest, ie.Field, "The " + ie.Field + " is not valid: " + ie.Problem + "."
	}
	return 0, "", ""
}

func (u *UI) startJob(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, jobFormBody); fp != nil {
		http.Error(w, fp.msg, fp.status)
		return
	}
	ctx := r.Context()
	template, region, command := r.PostForm.Get("template"), r.PostForm.Get("region"), r.PostForm.Get("command")
	path, keep := strings.TrimSpace(r.PostForm.Get("artifact_path")), r.PostForm.Get("keep_on_failure") != ""
	c, err := vmsapi.CreatorFor(ctx, auth.FromContext(ctx), u.perms)
	var j runs.Job
	if err == nil {
		j, err = u.jobs.Start(ctx, c, runs.StartRequest{Template: template, Region: region, Command: command, ArtifactPath: path, KeepOnFailure: keep,
			ClientIP: u.clientIP(r)})
	}
	if err != nil {
		status, field, msg := startError(err)
		if status == 0 {
			u.jobsFailed(w, r, err)
			return
		}
		form, ferr := u.newJobForm(r, template, region)
		if ferr != nil {
			u.jobsFailed(w, r, ferr)
			return
		}
		form.Error, form.Field, form.Command, form.ArtifactPath, form.Keep = msg, field, command, path, keep
		u.renderStatus(w, r, status, "job-new", pageData{Title: "Run a job", Nav: nav("Jobs"), Page: form})
		return
	}
	target := jobsPage + "/" + j.ID
	if len(j.Warnings) > 0 {
		target += "?" + url.Values{warnedParam: {"1"}}.Encode()
	}
	seeOther(w, target)
}

// jobFileView is one of a job's artifact files.
type jobFileView struct{ Path, Size string }

// jobDetailView is a job's page.
type jobDetailView struct {
	Job jobView
	// Live says the job hasn't ended: the page follows it.
	Live      bool
	Canceling bool
	Error     string
	// Refused says a cancel came too late.
	Refused string
	// Warnings are the quota warnings of the start that led here.
	Warnings   []string
	Server     string
	ServerHref string
	ServerKept bool
	// KeepRefused is why a failed job that asked to keep its server
	// didn't.
	KeepRefused string
	Exit        string
	Signal      string
	MaxRuntime  string
	Started     dateText
	Ended       dateText
	KeepUntil   dateText
	// Output is the end of the job's output, OutputCut whether there is
	// more before it, and StreamURL where the page follows the rest.
	Output          string
	OutputSize      string
	OutputCut       bool
	OutputTruncated bool
	OutputExpired   bool
	StreamURL       string
	// ArtifactPath is "" for a job that collects none.
	ArtifactPath   string
	ArtifactsState string
	ArtifactsText  string
	ArtifactsError string
	ArtifactsHref  string
	Files          []jobFileView
	MoreFiles      int
	Sessions       []link
	KeepOnFailure  bool
}

func (u *UI) jobDetail(w http.ResponseWriter, r *http.Request, j runs.Job, status int, refused string) {
	ctx := r.Context()
	d := &jobDetailView{Job: viewJob(j, u.clock.Now()), Live: !j.State.Final(), Canceling: j.CancelRequested, Error: j.Error,
		Refused: refused, Server: j.VMName, ServerKept: j.ServerKept, KeepRefused: j.KeepRefused, Signal: j.Signal, MaxRuntime: config.FormatDuration(j.MaxRuntime),
		Started: optSeconds(j.StartedAt), Ended: optSeconds(j.EndedAt), KeepUntil: optDate(j.KeepUntil),
		OutputTruncated: j.OutputTruncated, OutputExpired: j.OutputExpired, ArtifactPath: j.ArtifactPath,
		ArtifactsState: j.Artifacts.State, ArtifactsError: j.Artifacts.Error, KeepOnFailure: j.KeepOnFailure}
	if d.Server == "" {
		d.Server = "a deleted server"
	} else {
		d.ServerHref = serversPage + "/" + j.VMID
	}
	if j.ExitCode != nil {
		d.Exit = strconv.Itoa(*j.ExitCode)
	}
	if r.URL.Query().Get(warnedParam) != "" {
		// The warnings the start got, as the quotas stand now.
		if u.quotas != nil {
			d.Warnings, _ = u.quotas.ExplainJob(ctx, j.UserID, j.VMID)
		}
	}
	start := max(j.OutputBytes-jobOutputShown, 0)
	out, err := u.jobs.ReadOutput(j.ID, start, jobOutputShown)
	if err != nil {
		u.jobsFailed(w, r, err)
		return
	}
	end := start + int64(len(out))
	d.Output, d.OutputCut, d.OutputSize = strings.ToValidUTF8(string(out), "�"), start > 0, size(end)
	if d.Live {
		d.StreamURL = "/api/jobs/" + url.PathEscape(j.ID) + "/output?offset=" + strconv.FormatInt(end, 10)
	}
	if j.Artifacts.State == runs.ArtifactsCollected {
		d.ArtifactsText = strconv.Itoa(j.Artifacts.Files) + " files, " + size(j.Artifacts.Bytes)
		d.ArtifactsHref = "/api/jobs/" + url.PathEscape(j.ID) + "/artifacts"
		files, err := u.jobs.Files(ctx, j.ID)
		if err != nil {
			u.jobsFailed(w, r, err)
			return
		}
		for i, f := range files {
			if i == jobFilesShown {
				break
			}
			d.Files = append(d.Files, jobFileView{Path: f.Path, Size: size(f.Size)})
		}
		d.MoreFiles = j.Artifacts.Files - len(d.Files)
	}
	if u.sessions != nil {
		for i, id := range j.Sessions {
			d.Sessions = append(d.Sessions, link{Label: "Session " + strconv.Itoa(i+1), Href: sessionsPage + "/" + id})
		}
	}
	u.renderStatus(w, r, status, "job", pageData{Title: "Job " + d.Job.Short, Nav: nav("Jobs"), Page: d})
}

// optSeconds is secondsOf for a time that may be unset.
func optSeconds(t time.Time) dateText {
	if t.IsZero() {
		return dateText{}
	}
	return secondsOf(t)
}

func (u *UI) jobPage(w http.ResponseWriter, r *http.Request) {
	j, err := runsapi.Visible(r.Context(), u.jobs, auth.FromContext(r.Context()), chi.URLParam(r, "id"))
	if err != nil {
		u.jobsFailed(w, r, err)
		return
	}
	u.jobDetail(w, r, j, http.StatusOK, "")
}

func (u *UI) cancelJob(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	j, err := runsapi.Visible(ctx, u.jobs, auth.FromContext(ctx), chi.URLParam(r, "id"))
	if err != nil {
		u.jobsFailed(w, r, err)
		return
	}
	if _, err := u.jobs.Cancel(ctx, j.ID); errors.Is(err, runs.ErrFinished) {
		if j, err = u.jobs.Get(ctx, j.ID); err != nil {
			u.jobsFailed(w, r, err)
			return
		}
		u.jobDetail(w, r, j, http.StatusConflict, "The job had ended already, so it wasn't canceled.")
		return
	} else if err != nil {
		u.jobsFailed(w, r, err)
		return
	}
	seeOther(w, jobsPage+"/"+j.ID)
}

func (u *UI) jobsFailed(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, runs.ErrNotFound) {
		u.renderStatus(w, r, http.StatusNotFound, "job-missing", pageData{Title: "No such job", Nav: nav("Jobs")})
		return
	}
	u.logger.Error("ui: a jobs page failed", slog.String("error", err.Error()),
		slog.String("request_id", server.RequestID(r.Context())))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	http.Error(w, "The page could not be rendered.", http.StatusInternalServerError)
}
