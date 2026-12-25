package vmsapi

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/enroll/enrollapi"
	"github.com/josegonzalez/tidepool/internal/homefiles"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// MaxArchiveDownloads is how many archives one agent downloads at once.
const MaxArchiveDownloads = 2

// MaxHomeApplyBody bounds POST /api/vms/{id}/home/apply's body, which
// may list 500 paths.
const MaxHomeApplyBody = 1 << 20

// downloads counts each agent's archive downloads in flight.
type downloads struct {
	mu sync.Mutex
	n  map[string]int
}

// take claims one of the agent's downloads, false when it has
// MaxArchiveDownloads.
func (d *downloads) take(agent string) (func(), bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.n[agent] >= MaxArchiveDownloads {
		return nil, false
	}
	d.n[agent]++
	return func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.n[agent]--; d.n[agent] == 0 {
			delete(d.n, agent)
		}
	}, true
}

// mountHomeSeed adds the agent's home seed routes (§7.9.2.1): GET
// /agent/home-seed and GET /agent/home-seed/archives/{id}, which streams
// the archive, at most MaxArchiveDownloads at once per agent.
func mountHomeSeed(r chi.Router, svc *vms.Service, log *slog.Logger) {
	inFlight := &downloads{n: map[string]int{}}
	serverID := func(w http.ResponseWriter, r *http.Request) (string, bool) {
		w.Header().Set("Cache-Control", "no-store")
		agent, _ := enrollapi.AgentFrom(r.Context())
		if agent.Identity.Kind != pki.KindVM {
			server.WriteError(w, http.StatusForbidden, "not_a_server", "Only servers' agents seed homes.")
			return "", false
		}
		return agent.Identity.ID, true
	}
	fail := func(w http.ResponseWriter, id string, err error) {
		switch {
		case errors.Is(err, vms.ErrUnknown):
			server.WriteError(w, http.StatusNotFound, "unknown_server", "No live server with an owner has this agent's id.")
		case errors.Is(err, homefiles.ErrNotFound):
			server.WriteError(w, http.StatusNotFound, "not_found", "The owner has no such archive.")
		default:
			log.Error("vms: reading a home seed", slog.String("vm", id), slog.String("error", err.Error()))
			server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
		}
	}
	r.Get("/agent/home-seed", func(w http.ResponseWriter, r *http.Request) {
		id, ok := serverID(w, r)
		if !ok {
			return
		}
		seed, err := svc.HomeSeed(r.Context(), id)
		if err != nil {
			fail(w, id, err)
			return
		}
		server.WriteJSON(w, http.StatusOK, HomeSeedJSON(seed))
	})
	r.Get("/agent/home-seed/archives/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, ok := serverID(w, r)
		if !ok {
			return
		}
		release, ok := inFlight.take(id)
		if !ok {
			server.WriteError(w, http.StatusTooManyRequests, "too_many_downloads",
				"This agent is downloading "+strconv.Itoa(MaxArchiveDownloads)+" archives already.")
			return
		}
		defer release()
		a, err := svc.HomeSeedArchive(r.Context(), id, chi.URLParam(r, "id"))
		if err != nil {
			fail(w, id, err)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(a.Size, 10))
		w.WriteHeader(http.StatusOK)
		if _, err := svc.CopyHomeArchive(r.Context(), a.ID, w); err != nil {
			// The status is sent: the agent sees a short body, which its
			// size check refuses.
			log.Warn("vms: streaming a home archive", slog.String("vm", id), slog.String("error", err.Error()))
		}
	})
}

// HomeSeedJSON is a home seed as the agent reads it.
func HomeSeedJSON(seed vms.HomeSeed) gen.AgentHomeSeed {
	out := gen.AgentHomeSeed{}
	out.Files = make([]gen.AgentHomeSeedFile, len(seed.Files))
	for i, f := range seed.Files {
		out.Files[i] = gen.AgentHomeSeedFile{Path: f.Path, Mode: f.Mode, Content: f.Content}
		if src, ok := seed.Sources[i]; ok {
			out.Files[i].Secret = new(SecretSourceJSON(src))
		}
	}
	if len(seed.Stores) > 0 {
		out.Stores = new(SecretStoresJSON(seed.Stores))
	}
	out.Archives = make([]struct {
		Id        string `json:"id"`
		Name      string `json:"name"`
		Sha256    string `json:"sha256"`
		SizeBytes int64  `json:"size_bytes"`
	}, len(seed.Archives))
	for i, a := range seed.Archives {
		out.Archives[i].Id, out.Archives[i].Name, out.Archives[i].Sha256, out.Archives[i].SizeBytes = a.ID, a.Name, a.SHA256, a.Size
	}
	return out
}

// HomeApplyJSON is what applying home files did, as the API shows it.
func HomeApplyJSON(res homeseed.Result, applied bool) gen.HomeApplyResult {
	out := gen.HomeApplyResult{Applied: applied, Written: list(res.Written), WrittenCount: res.WrittenCount,
		Overwritten: list(res.Overwritten), OverwrittenCount: res.OverwrittenCount, Skipped: make([]gen.HomeApplySkip, len(res.Skipped)),
		SkippedCount: res.SkippedCount, OverwriteDigest: res.OverwriteDigest}
	for i, s := range res.Skipped {
		out.Skipped[i] = gen.HomeApplySkip{Path: s.Path, Reason: s.Reason}
	}
	return out
}

// applyHome answers POST /api/vms/{id}/home/apply: only the server's
// owner re-applies their home files.
func (a *api) applyHome(w http.ResponseWriter, r *http.Request) {
	v, err := a.visible(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var body gen.HomeApplyRequest
	if r.ContentLength != 0 || r.Header.Get("Content-Type") != "" {
		if !server.DecodeJSON(w, r, MaxHomeApplyBody, &body) {
			return
		}
	}
	var prev *homeseed.Preview
	if body.Confirm != nil && *body.Confirm {
		prev = &homeseed.Preview{}
		if body.OverwriteDigest != nil {
			prev.OverwriteDigest = *body.OverwriteDigest
		}
		if body.Overwritten != nil {
			prev.Overwritten = *body.Overwritten
		}
		if len(prev.Overwritten) > homeseed.MaxListed {
			server.WriteError(w, http.StatusBadRequest, "bad_request",
				"overwritten may list at most "+strconv.Itoa(homeseed.MaxListed)+" paths, as a preview does.")
			return
		}
	}
	if v.OwnerID != auth.FromContext(r.Context()).User.ID {
		server.WriteError(w, http.StatusForbidden, "not_owner", "Only the server's owner can re-apply their home files.")
		return
	}
	res, err := a.svc.ApplyHome(r.Context(), v.ID, prev)
	if errors.Is(err, vms.ErrHomeApplyBusy) {
		server.WriteError(w, http.StatusTooManyRequests, "too_many_requests",
			"A home apply is already in progress, or there were too many previews in the last minute. Try again shortly.")
		return
	}
	if errors.Is(err, vms.ErrNoHomeApply) {
		msg := "The home files can't be applied: the server must be running with its agent connected."
		if why, ok := strings.CutPrefix(err.Error(), vms.ErrNoHomeApply.Error()+": "); ok {
			msg = "The home files can't be applied: " + why + "."
		}
		server.WriteError(w, http.StatusConflict, "conflict", msg)
		return
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, HomeApplyJSON(res, prev != nil))
}
