package ui

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/recording/recordingapi"
	"github.com/josegonzalez/tidepool/internal/recording/search"
)

// The sessions page's legal hold card (PRD §7.30.4, §14.4), for admins
// with a search: it places or lifts the holds of every recording the
// search selects, as POST /api/recordings/holds does. The first post
// counts them, and the page asks to confirm that count; the second
// sends it back and changes them, or says the count changed.

// bulkHoldView is the sessions page's legal hold card.
type bulkHoldView struct {
	Query  string
	Action string
	Reason string
	// Confirm, when set, is how many recordings the action changes,
	// for the admin to confirm.
	Confirm   bool
	Count     int
	Done      string
	Error     string
	MaxReason int
}

// bulkHoldOf returns the card for an admin's search, nil otherwise.
func bulkHoldOf(r *http.Request, q string) *bulkHoldView {
	if q == "" || !auth.FromContext(r.Context()).ActsAsAdmin() {
		return nil
	}
	v := &bulkHoldView{Query: q, Action: "place", MaxReason: recording.MaxHoldReason}
	vals := r.URL.Query()
	if n, err := strconv.Atoi(vals.Get("changed")); err == nil && n >= 0 {
		switch vals.Get("done") {
		case "place":
			v.Done = fmt.Sprintf("Placed %s under legal hold.", recordingsText(n))
		case "lift":
			v.Done = fmt.Sprintf("Lifted the legal hold of %s.", recordingsText(n))
		}
	}
	return v
}

// recordingsText says how many recordings.
func recordingsText(n int) string {
	if n == 1 {
		return "1 recording"
	}
	return strconv.Itoa(n) + " recordings"
}

// bulkHoldMessages say why a change by search was refused.
var bulkHoldMessages = map[error]string{
	recording.ErrHoldReason: "Give a reason of at most 500 characters.",
	recording.ErrTooMany:    "The search selects more than 10,000 recordings to change; narrow it.",
	search.ErrTimeout:       search.TimeoutMessage,
}

// sessionsHold counts (without expected_count) or changes (with it) the
// legal holds of the recordings the search q selects.
func (u *UI) sessionsHold(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.FormValue("q"))
	bulk := bulkHoldOf(r, q)
	if bulk == nil {
		// Only admins post here, and never without a search.
		http.Error(w, "A hold by search needs a search.", http.StatusBadRequest)
		return
	}
	bulk.Done = ""
	bulk.Reason = r.FormValue("reason")
	if r.FormValue("action") == "lift" {
		bulk.Action = "lift"
	}
	srch, err := recordingapi.ParseSearch(q)
	if err != nil {
		u.renderSessions(w, r, q, 0, nil)
		return
	}
	if srch.Where == "" {
		// Never every recording at once.
		http.Error(w, "A hold by search needs a search.", http.StatusBadRequest)
		return
	}
	p := auth.FromContext(r.Context())
	req := recording.HoldRequest{Filter: recording.Filter{Where: srch.Where, Args: srch.Args}, Hold: bulk.Action == "place",
		Reason: bulk.Reason, ByID: p.User.ID}
	expected, err := strconv.Atoi(r.FormValue("expected_count"))
	req.DryRun, req.Expected = err != nil, expected
	recordingapi.NarrowSearch(p, false, &req.Filter)
	ctx, cancel := u.search.Bound(r.Context())
	defer cancel()
	if req.DryRun {
		// The reason is checked before counting, so the confirmation
		// never asks for a change that will be refused.
		if _, err := recording.CheckHoldReason(bulk.Reason); err != nil {
			bulk.Error = bulkHoldMessages[recording.ErrHoldReason]
			u.renderSessions(w, r, q, 0, bulk)
			return
		}
	}
	res, err := u.sessions.HoldMatching(ctx, req)
	err = search.TimedOut(ctx, err)
	var mismatch *recording.CountMismatchError
	switch {
	case errors.As(err, &mismatch):
		// The count changed since it was confirmed: confirm the new one.
		bulk.Confirm, bulk.Count = true, mismatch.Matched
		bulk.Error = fmt.Sprintf("The search selects %s now, not %d: confirm again.", recordingsText(mismatch.Matched),
			mismatch.Expected)
	case err != nil:
		msg, ok := "", false
		for e, m := range bulkHoldMessages {
			if errors.Is(err, e) {
				msg, ok = m, true
			}
		}
		if !ok {
			u.sessionPageFailed(w, r, err)
			return
		}
		bulk.Error = msg
	case req.DryRun:
		bulk.Confirm, bulk.Count = true, res.Matched
	default:
		v := url.Values{"q": {q}, "done": {bulk.Action}, "changed": {strconv.Itoa(res.Changed)}}
		http.Redirect(w, r, sessionsPage+"?"+v.Encode(), http.StatusSeeOther)
		return
	}
	u.renderSessions(w, r, q, 0, bulk)
}
