package commands

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// The exit statuses of `run` for a job whose command has none (PRD
// §7.31), as timeout(1), docker and a shell's interrupt use them.
const (
	exitJobTimedOut = 124
	exitJobErrored  = 125
	exitJobCanceled = 130
)

// jobArgument is a job named by its id.
var jobArgument = command.Argument{Name: "job", Description: "the job's id", Optional: false, Type: command.ArgumentString}

// jobFinal reports whether the job has ended.
func jobFinal(s gen.RunJobState) bool {
	switch s {
	case "starting", "running", "collecting":
		return false
	}
	return true
}

// jobExit is the exit status `run` ends with for a job that ended: the
// command's own only when the job passed or failed, since a job canceled
// or timed out after its command ended, as while its artifacts were
// read, still has one.
func jobExit(j gen.RunJob) int {
	switch {
	case j.State == "timed_out":
		return exitJobTimedOut
	case j.State == "canceled":
		return exitJobCanceled
	case j.ExitCode != nil && (j.State == "passed" || j.State == "failed"):
		return *j.ExitCode
	}
	return exitJobErrored
}

// jobSize is a size in bytes for a person.
func jobSize(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d bytes", n)
	}
	return config.HumanSize(n)
}

// jobLine is a job's end in a sentence.
func jobLine(j gen.RunJob) string {
	line := "Job " + j.Id + " " + strings.ReplaceAll(string(j.State), "_", " ")
	switch {
	case j.State == "errored" && j.Error != nil:
		line += ": " + visible.Line(*j.Error)
	case j.ExitCode != nil && j.State == "failed":
		line += fmt.Sprintf(" (exit status %d)", *j.ExitCode)
	}
	switch {
	case j.ServerKept:
		line += "; its server " + j.VmName + " was kept"
	case j.KeepRefused != nil:
		line += "; its server wasn't kept: " + visible.Line(*j.KeepRefused)
	}
	if j.Artifacts.State == "collected" {
		line += fmt.Sprintf("; %d artifact files (%s)", j.Artifacts.Files, jobSize(j.Artifacts.Bytes))
	}
	return line
}

// jobText is a job as `jobs show` prints it.
func jobText(j gen.RunJob) string {
	var b strings.Builder
	row := func(k, v string) { fmt.Fprintf(&b, "%-12s %s\n", k+":", v) }
	row("Job", j.Id)
	state := strings.ReplaceAll(string(j.State), "_", " ")
	if j.CancelRequested {
		state += " (canceling)"
	}
	row("State", state)
	if j.Error != nil {
		row("Error", visible.Line(*j.Error))
	}
	row("Command", visible.Line(j.Command))
	row("Owner", j.Owner)
	row("Template", j.Template)
	server := j.VmName + " (" + j.VmId + ")"
	if j.ServerKept {
		server += ", kept"
	}
	row("Server", server)
	if j.KeepRefused != nil {
		row("Not kept", visible.Line(*j.KeepRefused))
	}
	if j.ExitCode != nil {
		row("Exit status", strconv.Itoa(*j.ExitCode))
	}
	if j.Signal != nil {
		row("Signal", visible.Line(*j.Signal))
	}
	row("Max runtime", j.MaxRuntime)
	row("Created", j.CreatedAt.UTC().Format(time.RFC3339))
	if j.StartedAt != nil {
		row("Started", j.StartedAt.UTC().Format(time.RFC3339))
	}
	if j.EndedAt != nil {
		row("Ended", j.EndedAt.UTC().Format(time.RFC3339))
	}
	out := jobSize(j.OutputBytes)
	switch {
	case j.OutputExpired:
		out = "deleted at its retention"
	case j.OutputTruncated:
		out += " (truncated)"
	}
	row("Output", out)
	if j.ArtifactPath != nil {
		art := string(j.Artifacts.State)
		switch {
		case j.Artifacts.State == "collected":
			art = fmt.Sprintf("%d files, %s, from %s", j.Artifacts.Files, jobSize(j.Artifacts.Bytes), visible.Line(*j.ArtifactPath))
		case j.Artifacts.Error != nil:
			art = strings.ReplaceAll(art, "_", " ") + ": " + visible.Line(*j.Artifacts.Error)
		}
		row("Artifacts", art)
	}
	if j.KeepUntil != nil {
		row("Kept until", j.KeepUntil.UTC().Format(time.RFC3339))
	}
	if j.Sessions != nil && len(*j.Sessions) > 0 {
		row("Sessions", strings.Join(*j.Sessions, ", "))
	}
	return strings.TrimRight(b.String(), "\n")
}

// jobFollower follows a job's output stream.
type jobFollower struct {
	c   *apiCommand
	clk clock.Clock
	// out gets the output; nil drops it.
	out io.Writer
	// until, when not negative, ends the follow once that much output
	// was read, for the output a job has now.
	until  int64
	offset int64
	job    gen.RunJob
}

// follow reads the job's output stream (PRD §13.9) from the follower's
// offset until the job ends, or until its until. A stream that ends, is
// refused as busy or can't be reached is opened again from the output
// read, after a wait that doubles from firstRetry to maxRetry until a
// stream sends something.
func (f *jobFollower) follow(ctx context.Context) (gen.RunJob, error) {
	if f.clk == nil {
		f.clk = clock.New()
	}
	var delay time.Duration
	for {
		done, delivered, err := f.stream(ctx)
		switch {
		case done:
			return f.job, err
		case ctx.Err() != nil:
			return f.job, command.NewUserError("interrupted; job "+f.job.Id+" goes on",
				"Follow it with `tidepool jobs logs --follow "+f.job.Id+"`, or cancel it with `tidepool jobs cancel "+f.job.Id+"`.")
		case err != nil && !retryable(err):
			return f.job, err
		}
		if delay == 0 || delivered {
			delay = firstRetry
		} else {
			delay = min(2*delay, maxRetry)
		}
		wait := f.clk.NewTimer(delay)
		select {
		case <-wait.C():
		case <-ctx.Done():
			wait.Stop()
		}
	}
}

// stream opens the stream and handles its events. It reports whether
// the follow is over, whether the stream sent an event, and the error
// that ended it.
func (f *jobFollower) stream(ctx context.Context) (done, delivered bool, err error) {
	if f.until >= 0 && f.offset >= f.until {
		return true, false, nil
	}
	path := "/api/jobs/" + url.PathEscape(f.job.Id) + "/output?offset=" + strconv.FormatInt(f.offset, 10)
	resp, err := f.c.send(ctx, http.MethodGet, path, nil, eventStream)
	if err != nil {
		return false, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if ct := resp.Header.Get("Content-Type"); !isEventStream(ct) {
		return true, false, command.NewUserError(fmt.Sprintf("the server answered with %q rather than an event stream", ct),
			"Check --server names a Tidepool server.")
	}
	r := bufio.NewReader(resp.Body)
	for {
		ev, err := readEvent(r)
		if err != nil {
			return false, delivered, nil
		}
		delivered = true
		switch ev.typ {
		case "output":
			var o gen.RunJobOutput
			if json.Unmarshal([]byte(ev.data), &o) != nil {
				continue
			}
			if f.out != nil {
				if _, err := f.out.Write(o.Data); err != nil {
					return true, true, command.NewUserError("can't write the output: "+err.Error(), "")
				}
			}
			f.offset = o.Offset
			if f.until >= 0 && f.offset >= f.until {
				return true, true, nil
			}
		case "state", "end":
			var j gen.RunJob
			if json.Unmarshal([]byte(ev.data), &j) == nil {
				f.job = j
			}
			if ev.typ == "end" {
				return true, true, nil
			}
		}
	}
}
