package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/homefiles"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/secrets"
)

// Home seeding (§7.9.2.1). A home is new until a run of its server
// with an owner succeeds, or its home_seed step does: a home volume until
// volumes.seeded_at is set, and a server's own home (a fresh home, or the
// instance's disk on a provider without volumes) until vms.home_seeded_at
// is. In sync mode the agent decides, from its restore (§7.9.5), and the
// step only runs once per server. Volume mode seeds from a snapshot when
// the volume is made, so the step doesn't run, and neither does it when
// there is nothing to seed.

// seededAt is a new volume's seeded_at: a home made from a snapshot
// of a home of the owner's (restored or copied) holds that home's files
// already, so it counts as seeded: the seed never overwrites them, and
// the owner's dotfiles ran in it. One made from the template's seed
// snapshot holds the template's files and is new still, for the
// owner's dotfiles (§7.20.1); the home_seed step doesn't run in volume
// mode whatever it says.
func seededAt(vol Volume, now time.Time) any {
	if vol.Kind == VolumeHome && vol.SourceSnapshotID != "" && !vol.seedCopy {
		return now
	}
	return nil
}

// StepHomeSeed seeds a new home, after the account exists.
const StepHomeSeed = "home_seed"

// HomeSeedPlan is how the home_seed step seeds the owner's home.
type HomeSeedPlan struct {
	// OnlyIfNew seeds only when the run's sync restore found the home
	// new (§7.9.5).
	OnlyIfNew bool
}

// ErrNoHomeApply means home files can't be applied to a server now: it
// isn't running, or its agent isn't connected.
var ErrNoHomeApply = errors.New("vms: the server's agent can't apply home files now")

// ErrHomeApplyBusy means the user has a home apply in flight, or has
// previewed MaxHomePreviews times in the last minute.
var ErrHomeApplyBusy = errors.New("vms: a home apply is already in progress, or there were too many previews")

// MaxHomePreviews is how many home apply previews a user may ask for
// in a minute; a user has one apply or preview in flight at a time.
const MaxHomePreviews = 10

// HomeApplier asks a server's agent to write its owner's home seed into
// their home, holding to the preview prev, or, without one, to say what
// it would write (§7.9.2.1): a call through the server's tunnel.
type HomeApplier func(ctx context.Context, vmID string, prev *homeseed.Preview) (homeseed.Result, error)

// applyLimiter holds each user's home applies: one in flight, and at
// most MaxHomePreviews previews in a minute.
type applyLimiter struct {
	mu       sync.Mutex
	inFlight map[string]bool
	previews map[string][]time.Time
}

// take claims the user's apply, or ErrHomeApplyBusy.
func (l *applyLimiter) take(userID string, preview bool, now time.Time) (func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.inFlight == nil {
		l.inFlight, l.previews = map[string]bool{}, map[string][]time.Time{}
	}
	for u, times := range l.previews {
		kept := slices.DeleteFunc(times, func(t time.Time) bool { return now.Sub(t) >= time.Minute })
		if len(kept) == 0 {
			delete(l.previews, u)
		} else {
			l.previews[u] = kept
		}
	}
	if l.inFlight[userID] || (preview && len(l.previews[userID]) >= MaxHomePreviews) {
		return nil, ErrHomeApplyBusy
	}
	if preview {
		l.previews[userID] = append(l.previews[userID], now)
	}
	l.inFlight[userID] = true
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		delete(l.inFlight, userID)
	}, nil
}

// newHome is whether a server's home is new, for the steps that run
// only then: home_seed and dotfiles (§7.20.1).
type newHome struct {
	// isNew is whether the home may be new, and ask whether only the
	// run can tell: a sync restore that found no manifest, or the mount
	// script's TIDEPOOL_HOME_NEW.
	isNew, ask bool
	// userSeed is whether the owner has home files or archives.
	userSeed bool
}

// homeNew reads whether the server's home is new.
func (s *Service) homeNew(ctx context.Context, id string, set config.TemplateSettings) (newHome, error) {
	var vmSeeded, volSeeded sql.NullTime
	var hasVol bool
	var h newHome
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT v.home_seeded_at, vol.id IS NOT NULL, vol.seeded_at,
		EXISTS (SELECT 1 FROM home_files f WHERE f.user_id = v.owner_id) OR EXISTS (SELECT 1 FROM home_archives a WHERE a.user_id = v.owner_id)
		FROM vms v LEFT JOIN volumes vol ON vol.attached_vm_id = v.id AND vol.kind = 'home' WHERE v.id = ?`, id).
		Scan(&vmSeeded, &hasVol, &volSeeded, &h.userSeed)
	if err != nil {
		return h, err
	}
	switch {
	case set.Home.Mode == "sync" || set.Home.Mode == "network":
		// The agent knows whether the home is new.
		h.isNew, h.ask = !vmSeeded.Valid, !vmSeeded.Valid
	case hasVol:
		h.isNew = !volSeeded.Valid
	default:
		h.isNew = !vmSeeded.Valid
	}
	return h, nil
}

// homeSeedPlan says whether the server's run seeds its owner's home,
// and how.
func homeSeedPlan(h newHome, set config.TemplateSettings) *HomeSeedPlan {
	// Volume mode: the home starts as the seed snapshot's copy.
	if set.HomeSeed.Mode != "files" || (len(set.HomeFiles) == 0 && !h.userSeed) || !h.isNew {
		return nil
	}
	return &HomeSeedPlan{OnlyIfNew: h.ask}
}

// homeSeededTx records that the server's home is no longer new: its
// home volume's, and its own. An unclaimed pool server's run makes no
// home, so it changes nothing, and nor does a run whose network_mount
// got a temporary local home (§7.9.6): the network home it couldn't
// mount gets its own answer when a later run mounts it. Nor does a sync
// reader's run (§7.9.5), which never seeds: the server's first run as
// the writer asks again. Nor does a job's server (§7.31), which runs no
// dotfiles: a home volume it used is new still for the owner's first
// server of their own. Nor does a run whose dotfiles step couldn't read
// the owner's settings (dotfiles_pending), so the next run tries again.
func (s *Service) homeSeededTx(ctx context.Context, tx *sql.Tx, id string) error {
	now := s.clock.Now().UTC()
	res, err := tx.ExecContext(ctx, `UPDATE vms SET home_seeded_at = coalesce(home_seeded_at, ?) WHERE id = ? AND coalesce(owner_id, '') != ''
		AND coalesce(pool_state, '') != ? AND home_mode != ? AND sync_role != ? AND is_job = 0 AND dotfiles_pending = 0`,
		now, id, PoolUnclaimed, HomeLocal, SyncReader)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	_, err = tx.ExecContext(ctx, `UPDATE volumes SET seeded_at = coalesce(seeded_at, ?) WHERE attached_vm_id = ? AND kind = 'home'`,
		now, id)
	return err
}

// HomeSeed is what seeds a server owner's home: the template version's
// home files and then the owner's, their text rendered, and the owner's
// archives, oldest first. A file with a Secret holds that secret's
// value, which the agent fetches from Sources, by the file's index, in
// one of Stores (§7.19); the control server never has it.
type HomeSeed struct {
	Files    []homeseed.File
	Archives []homefiles.Archive
	Sources  map[int]SecretFetch
	Stores   []secrets.Store
}

// HomeSeed returns the seed of the server's owner's home (§7.9.2.1).
// A server that's terminated, has no owner or doesn't exist answers
// ErrUnknown.
func (s *Service) HomeSeed(ctx context.Context, id string) (HomeSeed, error) {
	v, err := s.Get(ctx, id)
	if errors.Is(err, ErrNotFound) || (err == nil && (v.OwnerID == "" || v.State == StateTerminated)) {
		return HomeSeed{}, ErrUnknown
	}
	if err != nil {
		return HomeSeed{}, err
	}
	ver, err := s.tpls.Version(ctx, v.TemplateID, v.TemplateVersion)
	if err != nil {
		return HomeSeed{}, fmt.Errorf("vms: reading the template of %s: %w", id, err)
	}
	var vars homeseed.Vars
	var name, email sql.NullString
	if err := s.st.ReadDB().QueryRowContext(ctx, `SELECT username, display_name, email FROM users WHERE id = ?`, v.OwnerID).
		Scan(&vars.Username, &name, &email); err != nil {
		return HomeSeed{}, fmt.Errorf("vms: reading the owner of %s: %w", id, err)
	}
	vars.Name, vars.Email = name.String, email.String
	vars.ServerName, vars.ServerRegion, vars.TemplateName, vars.URL = v.Name, v.Region, v.TemplateName, s.cfg().Server.PublicURL
	files := append([]homeseed.File(nil), ver.Settings.HomeFiles...)
	mine := len(files)
	ss, err := s.serverSecrets(ctx, v.OwnerID, ver.Settings,
		secrets.Vars{Username: vars.Username, ServerName: v.Name, ServerID: v.ID, TemplateName: v.TemplateName})
	if err != nil {
		return HomeSeed{}, fmt.Errorf("vms: reading the secret refs of %s: %w", id, err)
	}
	var out HomeSeed
	if s.homes != nil {
		own, err := s.homes.SeedFiles(ctx, v.OwnerID)
		if err != nil {
			return HomeSeed{}, err
		}
		files = append(files, own...)
		if out.Archives, err = s.homes.Archives(ctx, v.OwnerID); err != nil {
			return HomeSeed{}, err
		}
	}
	var sources []SecretFetch
	for i, f := range files {
		mode, err := homeseed.ParseMode(f.Mode)
		if err != nil {
			// Validation refuses these; one stored before a rule changed
			// is left out.
			continue
		}
		if f.Secret != "" {
			// A template's file names a template ref, and the owner's
			// one of their own. A ref that is gone can't be fetched.
			refs, src := ss.template, SecretFetch{Ref: secrets.Ref{Name: f.Secret}}
			if i >= mine {
				refs, src.User = ss.user, true
			}
			if at := slices.IndexFunc(refs, func(r SecretFetch) bool { return r.Name == f.Secret }); at >= 0 {
				src = refs[at]
			}
			if out.Sources == nil {
				out.Sources = map[int]SecretFetch{}
			}
			out.Sources[len(out.Files)] = src
			sources = append(sources, src)
			out.Files = append(out.Files, homeseed.File{Path: f.Path, Mode: homeseed.FormatMode(mode), Secret: f.Secret})
			continue
		}
		out.Files = append(out.Files, homeseed.File{Path: f.Path, Mode: homeseed.FormatMode(mode),
			Content: homeseed.Render(f.Content, vars)})
	}
	out.Stores = ss.storesOf(sources)
	return out, nil
}

// HomeSeedArchive returns one of the server owner's archives, without
// its bytes; ErrUnknown as HomeSeed, and homefiles.ErrNotFound for an
// archive the owner doesn't have. CopyHomeArchive writes its bytes.
func (s *Service) HomeSeedArchive(ctx context.Context, id, archiveID string) (homefiles.Archive, error) {
	v, err := s.Get(ctx, id)
	if errors.Is(err, ErrNotFound) || (err == nil && (v.OwnerID == "" || v.State == StateTerminated)) {
		return homefiles.Archive{}, ErrUnknown
	}
	if err != nil {
		return homefiles.Archive{}, err
	}
	if s.homes == nil {
		return homefiles.Archive{}, homefiles.ErrNotFound
	}
	return s.homes.Archive(ctx, v.OwnerID, archiveID)
}

// CopyHomeArchive writes the bytes of an archive HomeSeedArchive
// returned to w, a piece at a time.
func (s *Service) CopyHomeArchive(ctx context.Context, archiveID string, w io.Writer) (int64, error) {
	return s.homes.CopyArchive(ctx, archiveID, w)
}

// ApplyHome asks the running server's agent to write its owner's home
// seed into their home again (§7.9.2.1), holding to the preview prev,
// or, without one, what it would write. Writing is audited
// (home.apply). A server that isn't running, or whose agent can't be
// reached, answers ErrNoHomeApply; an owner with an apply in flight, or
// too many previews, ErrHomeApplyBusy.
func (s *Service) ApplyHome(ctx context.Context, id string, prev *homeseed.Preview) (homeseed.Result, error) {
	v, err := s.Get(ctx, id)
	if err != nil {
		return homeseed.Result{}, err
	}
	if v.State != StateRunning || s.homeApply == nil {
		return homeseed.Result{}, ErrNoHomeApply
	}
	confirm := prev != nil
	release, err := s.applies.take(v.OwnerID, !confirm, s.clock.Now())
	if err != nil {
		return homeseed.Result{}, err
	}
	defer release()
	res, err := s.homeApply(ctx, id, prev)
	if err != nil {
		s.log.Warn("vms: applying home files failed", "vm", id, "error", err.Error())
		return homeseed.Result{}, fmt.Errorf("%w: %s", ErrNoHomeApply, err.Error())
	}
	if confirm {
		err = s.rec.Record(ctx, audit.Entry{Action: "home.apply", Target: audit.Target{Type: "vm", ID: v.ID, Name: v.Name},
			Details: map[string]any{"written": res.WrittenCount, "overwritten": res.OverwrittenCount, "skipped": res.SkippedCount}})
	}
	return res, err
}
