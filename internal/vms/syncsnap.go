package vms

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/objstore"
	"github.com/josegonzalez/tidepool/internal/quotas"
)

// Snapshots of sync homes (§7.29, §7.9.5). A sync home has no volume, so
// its snapshot is a copy within object storage, under the owner's
// home-snapshots prefix (homesync.SnapshotPrefix), which only the
// control server reads and writes with its own keys: agents are
// presigned keys under the home's prefix only, so no server can read,
// change or delete a snapshot, and no route serves a snapshot's
// content. A restore always goes into the snapshot owner's own home.
//
// Each snapshot is a manifest, manifests/<id>.json, the home's manifest
// as last pushed without the entries the excludes match, and its blobs
// are copied (CopyObject, within the store) into one pool, blobs/<hash>,
// shared by all the owner's snapshots, only when the pool doesn't hold
// them yet. A snapshot never names a blob of the live home, so a push's
// deletes can't break it; a blob a push deletes while it is copied fails
// the attempt, and the job tries again from the new manifest. Deleting a
// snapshot deletes its manifest, then the pool's blobs no remaining
// snapshot names (collectPool). Taking, restoring and collecting run one
// at a time per owner (lockPool).
//
// The storage quota counts the pool as the control server lists it
// (sync_homes.snapshot_bytes, each blob once however many snapshots
// share it) on top of the live home; a snapshot being taken counts at
// the home's measured size until it is available. Scheduled snapshots
// follow the template's snapshots.schedule and snapshots.keep per home
// (CheckSchedules), and on-demand ones are kept until deleted.

// KindHomeRestore restores a sync home from one of its snapshots.
const KindHomeRestore = "home.restore"

// snapshotTimeout bounds one attempt of taking, restoring or collecting
// a sync home's snapshots.
const snapshotTimeout = 30 * time.Minute

// snapPrefix is the object storage prefix of the user's home snapshots.
func (s *Service) snapPrefix(userID string) string {
	return homesync.SnapshotPrefix(s.cfg().Storage.ObjectStorage.Prefix, userID)
}

// lockPool takes the user's snapshot pool, and returns what releases it.
func (s *Service) lockPool(userID string) func() {
	mu, _ := s.snapPools.LoadOrStore(userID, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	return mu.(*sync.Mutex).Unlock
}

// registerSyncSnapshots registers the sync home restore job.
func (s *Service) registerSyncSnapshots() {
	s.queue.Register(KindHomeRestore, s.runHomeRestore, jobs.AttemptTimeout(snapshotTimeout))
}

// homeSnapshotExcludes are the patterns a snapshot of the user's sync
// home leaves out: set's home.excludes (the scheduling template's) or,
// when set is nil, those of the template of the server that last pushed
// the home, and the user's own.
func (s *Service) homeSnapshotExcludes(ctx context.Context, userID string, set *config.TemplateSettings) ([]string, error) {
	user, err := s.HomeExcludes(ctx, userID)
	if err != nil {
		return nil, err
	}
	if set == nil {
		var last sql.NullString
		if err := s.st.ReadDB().QueryRowContext(ctx, `SELECT last_push_vm_id FROM sync_homes WHERE user_id = ?`, userID).
			Scan(&last); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		set = &config.TemplateSettings{}
		if v, err := s.Get(ctx, last.String); err == nil {
			if got, err := s.settings(ctx, versions{}, v); err == nil {
				set = &got
			}
		}
	}
	return homesync.Excludes(*set, user), nil
}

// TakeHomeSnapshot takes a snapshot of the user's sync home on demand,
// for the actor in ctx: the user or an admin (the caller checks who
// may). It answers the snapshot as creating; a job copies it. Audited as
// snapshot.create.
func (s *Service) TakeHomeSnapshot(ctx context.Context, userID string) (Snapshot, error) {
	if _, err := s.objClient(); err != nil {
		return Snapshot{}, err
	}
	excludes, err := s.homeSnapshotExcludes(ctx, userID, nil)
	if err != nil {
		return Snapshot{}, err
	}
	var n Snapshot
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		n, err = s.takeHomeSnapshotTx(ctx, tx, userID, homeSnap{excludes: excludes})
		return err
	})
	return n, err
}

// homeSnap is how takeHomeSnapshotTx takes a sync home's snapshot.
type homeSnap struct {
	// keep is a scheduled snapshot's snapshots.keep, 0 for one on demand.
	keep     int
	excludes []string
	// note, extra and restore are a restore's snapshot of the home first:
	// its note, the restored snapshot's size checked with it against the
	// storage quota, and that the restore's job copies it.
	note    string
	extra   int64
	restore bool
}

// takeHomeSnapshotTx records a snapshot of the user's sync home as
// creating, checking the storage quota at the home's measured size, and
// enqueues the job that copies it, unless o.restore.
func (s *Service) takeHomeSnapshotTx(ctx context.Context, tx *sql.Tx, userID string, o homeSnap) (Snapshot, error) {
	keep := o.keep
	var username string
	if err := tx.QueryRowContext(ctx, `SELECT username FROM users WHERE id = ?`, userID).Scan(&username); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Snapshot{}, ErrNotFound
		}
		return Snapshot{}, err
	}
	var measured, keys int64
	var restoring sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT measured_bytes, measured_keys, restoring_snapshot_id FROM sync_homes WHERE user_id = ?`,
		userID).Scan(&measured, &keys, &restoring)
	switch {
	case errors.Is(err, sql.ErrNoRows) || (err == nil && keys == 0):
		return Snapshot{}, &VolumeStateError{Problem: "the sync home has nothing pushed yet; snapshot it once a server pushed it"}
	case err != nil:
		return Snapshot{}, err
	case restoring.Valid:
		return Snapshot{}, &VolumeStateError{Problem: "the sync home is being restored; try again once it is done"}
	}
	var pending int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM snapshots WHERE owner_id = ? AND source = 'sync' AND state = 'creating'`,
		userID).Scan(&pending); err != nil {
		return Snapshot{}, err
	}
	if pending > 0 {
		return Snapshot{}, &VolumeStateError{Problem: "a snapshot of the sync home is being taken; try again once it is done"}
	}
	if s.quotas != nil {
		if err := s.quotas.CheckStorageTx(ctx, tx, userID, measured+o.extra); err != nil {
			return Snapshot{}, err
		}
	}
	now := s.clock.Now().UTC()
	n := Snapshot{ID: newID(), Source: SnapshotSync, OwnerID: userID, OwnerName: username, Kind: VolumeHome,
		SourceSizeBytes: measured, SizeBytes: measured, State: SnapshotCreating, Scheduled: keep > 0, Note: o.note,
		CreatedAt: now, UpdatedAt: now}
	if a := audit.ActorFrom(ctx); keep == 0 && (a.Kind == audit.KindUser || a.Kind == audit.KindToken) {
		n.CreatedBy, n.CreatedByName = a.ID, a.Name
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO snapshots (id, source, volume_id, owner_id, kind, provider_id, region,
		source_size_bytes, size_bytes, state, scheduled, created_by, note, created_at, updated_at)
		VALUES (?, 'sync', '', ?, 'home', '', '', ?, ?, ?, ?, ?, ?, ?, ?)`, n.ID, n.OwnerID, n.SourceSizeBytes, n.SizeBytes, n.State,
		n.Scheduled, nullStr(n.CreatedBy), nullStr(n.Note), now, now); err != nil {
		return Snapshot{}, err
	}
	details := map[string]any{"sync_home": userID, "scheduled": n.Scheduled, "source_size": config.FormatSize(measured)}
	if o.note != "" {
		details["note"] = o.note
	}
	if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "snapshot.create", Target: snapshotTarget(n), Details: details}); err != nil {
		return Snapshot{}, err
	}
	if o.restore {
		return n, nil
	}
	_, _, err = s.queue.EnqueueTx(ctx, tx, KindSnapshotCreate, snapshotPayload{SnapshotID: n.ID, Keep: keep, Excludes: o.excludes},
		jobs.MaxAttempts(3))
	return n, err
}

// HasSyncHome reports whether the user has a sync home with something
// pushed, which can be snapshotted.
func (s *Service) HasSyncHome(ctx context.Context, userID string) (bool, error) {
	return homeHasPushTx(ctx, s.st.ReadDB(), userID)
}

// homeHasPushTx reports whether the user's sync home holds anything:
// its last measurement found objects.
func homeHasPushTx(ctx context.Context, tx rowQuerier, userID string) (bool, error) {
	var keys int64
	err := tx.QueryRowContext(ctx, `SELECT measured_keys FROM sync_homes WHERE user_id = ?`, userID).Scan(&keys)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return keys > 0, err
}

// checkHomeSchedules takes the scheduled snapshots of sync homes that
// are due: a user's home, once a run, when the schedule of the template
// of one of their servers that isn't terminated or failed (as of the
// version it was created with) is due since the home's last scheduled
// snapshot, keeping that template's snapshots.keep. A home first seen
// waits for the schedule's next time, and one the storage quota refuses
// is skipped with a line in its owner's feed.
func (s *Service) checkHomeSchedules(ctx context.Context, cache versions, now time.Time) (int, error) {
	list, err := vmsWhere(ctx, s.st.ReadDB(), `owner_id IS NOT NULL AND owner_id != ''
		AND state NOT IN ('terminating', 'terminated', 'failed') AND owner_id IN (SELECT user_id FROM sync_homes)`)
	if err != nil {
		return 0, err
	}
	done := map[string]bool{}
	n := 0
	for _, v := range list {
		if done[v.OwnerID] {
			continue
		}
		set, err := s.settings(ctx, cache, v)
		if err != nil || set.Home.Mode != "sync" {
			continue
		}
		sc, err := config.CompileSchedule(set.Snapshots.Schedule)
		if err != nil || !sc.On() {
			continue
		}
		var last sql.NullTime
		if err := s.st.ReadDB().QueryRowContext(ctx, `SELECT snapshots_at FROM sync_homes WHERE user_id = ?`, v.OwnerID).
			Scan(&last); err != nil {
			return n, err
		}
		if last.Valid {
			if next, ok := sc.Next(last.Time); !ok || next.After(now) {
				continue
			}
		}
		done[v.OwnerID] = true
		took, err := s.takeHomeScheduled(ctx, v, set, !last.Valid, now)
		if err != nil {
			return n, err
		}
		if took {
			n++
		}
	}
	return n, nil
}

// takeHomeScheduled records the schedule's run on the owner's sync home
// and, unless first (the home is first seen), takes its scheduled
// snapshot: a home with nothing pushed, being restored, or with a
// snapshot being taken is skipped silently, and one the storage quota
// refuses with a line in its owner's feed.
func (s *Service) takeHomeScheduled(ctx context.Context, v VM, set config.TemplateSettings, first bool, now time.Time) (bool, error) {
	excludes, err := s.homeSnapshotExcludes(ctx, v.OwnerID, &set)
	if err != nil {
		return false, err
	}
	var stateErr *VolumeStateError
	var exceeded *quotas.ExceededError
	took := false
	err = s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		if _, err := tx.ExecContext(ctx, `UPDATE sync_homes SET snapshots_at = ? WHERE user_id = ?`, now, v.OwnerID); err != nil {
			return err
		}
		if first {
			return nil
		}
		_, err := s.takeHomeSnapshotTx(ctx, tx, v.OwnerID, homeSnap{keep: set.Snapshots.Keep, excludes: excludes})
		switch {
		case errors.As(err, &exceeded):
			t := homeTarget(v.OwnerID, v.OwnerName)
			return record(activity.Entry{Kind: activity.KindLifecycle, Action: "snapshot.skip", OwnerID: v.OwnerID,
				TargetType: t.Type, TargetID: t.ID, TargetName: t.Name, Summary: "scheduled snapshot skipped: " + exceeded.Message()})
		case errors.As(err, &stateErr):
			return nil
		case err != nil:
			return err
		}
		took = true
		return nil
	})
	return took, err
}

// errNothingPushed is a sync home with no manifest.
var errNothingPushed = jobs.Safe(errors.New("the sync home has nothing pushed yet"))

// readManifestAt reads and checks the manifest at key.
func readManifestAt(ctx context.Context, c *objstore.Client, key string) (homesync.Manifest, error) {
	body, err := c.Open(ctx, key)
	if err != nil {
		return homesync.Manifest{}, err
	}
	defer func() { _ = body.Close() }()
	return homesync.ReadManifest(body)
}

// listHashes returns the blobs under prefix (a home's or snapshots'),
// by hash, with their sizes.
func listHashes(ctx context.Context, c *objstore.Client, prefix string) (map[string]int64, error) {
	out := map[string]int64{}
	_, _, err := c.UsageEach(ctx, prefix+homesync.BlobsPrefix, 0, func(key string) {
		if h := homesync.HashOf(strings.TrimPrefix(key, prefix)); h != "" {
			out[h] = 0
		}
	})
	return out, err
}

// runSyncSnapshotCreate copies a sync home's snapshot: its manifest
// without the excluded entries, and the blobs the pool lacks. A failed
// attempt is tried again until the job's last; then the snapshot is
// dropped, with a line in the owner's feed, and the pool collected.
func (s *Service) runSyncSnapshotCreate(ctx context.Context, job jobs.Job, n Snapshot, p snapshotPayload) error {
	unlock := s.lockPool(n.OwnerID)
	defer unlock()
	kept, err := s.copySnapshot(ctx, n, p.Excludes)
	if err != nil {
		if !errors.Is(err, errNothingPushed) && !lastAttempt(ctx, job, err) {
			return err
		}
		return s.syncSnapshotFailed(ctx, n, err)
	}
	s.measurePool(ctx, n.OwnerID)
	return s.syncSnapshotMade(ctx, n, kept, p.Keep)
}

// syncSnapshotMade records a sync home's snapshot as available, at the
// size of the files it kept, which a restore brings back, and prunes
// the home's scheduled snapshots past keep.
func (s *Service) syncSnapshotMade(ctx context.Context, n Snapshot, kept homesync.Manifest, keep int) error {
	ctx = context.WithoutCancel(ctx)
	return s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		size := kept.Bytes()
		if _, err := tx.ExecContext(ctx, `UPDATE snapshots SET state = 'available', size_bytes = ?, source_size_bytes = ?,
			size_reported = 1, error = NULL, updated_at = ? WHERE id = ? AND state = 'creating'`,
			size, size, s.clock.Now().UTC(), n.ID); err != nil {
			return err
		}
		if err := record(s.snapshotEntry(n, "snapshot.available", "snapshot of the sync home taken ("+config.FormatSize(size)+")")); err != nil {
			return err
		}
		if keep == 0 {
			return nil
		}
		return s.pruneTx(ctx, tx, n, keep)
	})
}

// copySnapshot copies the snapshot n of its owner's home leaving out
// excludes, and returns what it kept.
func (s *Service) copySnapshot(ctx context.Context, n Snapshot, excludes []string) (homesync.Manifest, error) {
	c, err := s.objClient()
	if err != nil {
		return homesync.Manifest{}, err
	}
	home, snaps := s.syncPrefix(n.OwnerID), s.snapPrefix(n.OwnerID)
	man, err := readManifestAt(ctx, c, home+homesync.ManifestKey)
	if objstore.IsNotFound(err) {
		return homesync.Manifest{}, errNothingPushed
	}
	if err != nil {
		return homesync.Manifest{}, err
	}
	kept := man.Without(homesync.NewMatcher(excludes))
	have, err := listHashes(ctx, c, snaps)
	if err != nil {
		return homesync.Manifest{}, err
	}
	for h := range kept.Hashes() {
		if _, ok := have[h]; ok {
			continue
		}
		if err := c.Copy(ctx, home+homesync.BlobKey(h), snaps+homesync.BlobKey(h)); err != nil {
			if objstore.IsNotFound(err) {
				return homesync.Manifest{}, fmt.Errorf("a push replaced the home while it was copied: %w", err)
			}
			return homesync.Manifest{}, err
		}
	}
	body, err := json.Marshal(kept)
	if err != nil {
		return homesync.Manifest{}, err
	}
	return kept, c.Put(ctx, snaps+homesync.SnapshotManifestKey(n.ID), body)
}

// syncSnapshotFailed drops a sync home's snapshot that couldn't be
// copied, with a line in its owner's feed and the audit log, and
// collects what it copied.
func (s *Service) syncSnapshotFailed(ctx context.Context, n Snapshot, cause error) error {
	msg := Printable(cause.Error(), 512)
	if err := s.snapshotFailed(ctx, n, msg, false); err != nil {
		return err
	}
	if err := s.collectPool(context.WithoutCancel(ctx), n.OwnerID); err != nil {
		s.log.Warn("vms: collecting a sync home's snapshots", "user", n.OwnerID, "error", err.Error())
	}
	return nil
}

// runSyncSnapshotDelete deletes a sync home's snapshot: its manifest and
// the pool's blobs no other snapshot names, then its row. It retries
// until it succeeds.
func (s *Service) runSyncSnapshotDelete(ctx context.Context, n Snapshot) error {
	unlock := s.lockPool(n.OwnerID)
	defer unlock()
	if err := s.collectPool(ctx, n.OwnerID); err != nil {
		return err
	}
	_, err := s.st.DB().ExecContext(context.WithoutCancel(ctx), `DELETE FROM snapshots WHERE id = ?`, n.ID)
	return err
}

// collectPool deletes from the user's snapshot prefix the manifests of
// snapshots that are gone or being deleted, then the blobs no remaining
// manifest names, and measures what is left. It deletes no blob unless
// it read every remaining manifest. The caller holds the pool.
func (s *Service) collectPool(ctx context.Context, userID string) error {
	c, err := s.objClient()
	if err != nil {
		return err
	}
	live := map[string]bool{}
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT id FROM snapshots WHERE owner_id = ? AND source = 'sync'
		AND state IN ('creating', 'available')`, userID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return err
		}
		live[id] = true
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	prefix := s.snapPrefix(userID)
	var manifests, blobs []string
	if _, _, err := c.UsageEach(ctx, prefix, 0, func(key string) {
		rel := strings.TrimPrefix(key, prefix)
		switch {
		case homesync.SnapshotIDOf(rel) != "":
			manifests = append(manifests, rel)
		case homesync.HashOf(rel) != "":
			blobs = append(blobs, rel)
		}
	}); err != nil {
		return err
	}
	named := map[string]bool{}
	for _, key := range manifests {
		if !live[homesync.SnapshotIDOf(key)] {
			if err := c.Delete(ctx, prefix+key); err != nil {
				return err
			}
			continue
		}
		man, err := readManifestAt(ctx, c, prefix+key)
		if err != nil {
			return fmt.Errorf("reading snapshot %s: %w", homesync.SnapshotIDOf(key), err)
		}
		for h := range man.Hashes() {
			named[h] = true
		}
	}
	for _, key := range blobs {
		if !named[homesync.HashOf(key)] {
			if err := c.Delete(ctx, prefix+key); err != nil {
				return err
			}
		}
	}
	s.measurePool(ctx, userID)
	return nil
}

// measurePool lists the user's snapshot prefix for the bytes the
// storage quota counts.
func (s *Service) measurePool(ctx context.Context, userID string) {
	ctx = context.WithoutCancel(ctx)
	c, err := s.objClient()
	if err != nil {
		return
	}
	keys, bytes, err := c.Usage(ctx, s.snapPrefix(userID))
	if err == nil {
		err = s.st.Tx(ctx, func(tx *sql.Tx) error {
			if _, err := s.ensureSyncRowTx(ctx, tx, userID); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `UPDATE sync_homes SET snapshot_bytes = ?, snapshot_keys = ? WHERE user_id = ?`,
				bytes, keys, userID)
			return err
		})
	}
	if err != nil {
		s.log.Warn("vms: measuring a sync home's snapshots", "user", userID, "error", err.Error())
	}
}

// HomeRestore is a restore of a sync home: the snapshot restored, and
// the on-demand snapshot of the home taken first so the restore can be
// undone, zero when the home held nothing.
type HomeRestore struct {
	Snapshot Snapshot
	Before   Snapshot
}

// RestoreHome restores the owner's sync home from the snapshot, for the
// actor in ctx (the caller checks who may): the home becomes the
// snapshot's files, replacing what it held, after an on-demand snapshot
// of the home as it is ("before restore of <id>"), so it can be undone.
// No server may hold the home's write lease, and none of the owner's
// sync home servers may be starting; creates and starts of them wait
// until it is done. The storage quota is checked for both snapshots at
// once: the home's measured size and the snapshot's. A job takes the
// first snapshot, then copies the restored one into the home. Audited as
// snapshot.restore with the first snapshot's id.
func (s *Service) RestoreHome(ctx context.Context, id string) (HomeRestore, error) {
	if _, err := s.objClient(); err != nil {
		return HomeRestore{}, err
	}
	n, err := s.GetSnapshot(ctx, id)
	if err != nil {
		return HomeRestore{}, err
	}
	excludes, err := s.homeSnapshotExcludes(ctx, n.OwnerID, nil)
	if err != nil {
		return HomeRestore{}, err
	}
	var before Snapshot
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if n, err = getSnapshot(ctx, tx, id); err != nil {
			return err
		}
		switch {
		case n.Source != SnapshotSync:
			return &VolumeStateError{Problem: "the snapshot is of a volume; it restores into a new volume"}
		case n.State != SnapshotAvailable:
			return &VolumeStateError{Problem: "the snapshot is " + n.State + "; only an available snapshot can be restored"}
		}
		if err := s.homeRestorableTx(ctx, tx, n.OwnerID); err != nil {
			return err
		}
		pushed, err := homeHasPushTx(ctx, tx, n.OwnerID)
		if err != nil {
			return err
		}
		details := map[string]any{"sync_home": n.OwnerID, "size": config.FormatSize(n.SourceSizeBytes)}
		if pushed {
			if before, err = s.takeHomeSnapshotTx(ctx, tx, n.OwnerID, homeSnap{excludes: excludes, note: "before restore of " + n.ID,
				extra: n.SourceSizeBytes, restore: true}); err != nil {
				return err
			}
			details["before_snapshot"] = before.ID
		} else if s.quotas != nil {
			if err := s.quotas.CheckStorageTx(ctx, tx, n.OwnerID, n.SourceSizeBytes); err != nil {
				return err
			}
		}
		res, err := tx.ExecContext(ctx, `UPDATE sync_homes SET restoring_snapshot_id = ?, updated_at = ? WHERE user_id = ?
			AND restoring_snapshot_id IS NULL`, n.ID, s.clock.Now().UTC(), n.OwnerID)
		if err != nil {
			return err
		}
		if c, _ := res.RowsAffected(); c != 1 {
			return &VolumeStateError{Problem: "the sync home is being restored; try again once it is done"}
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "snapshot.restore", Target: snapshotTarget(n),
			Details: details}); err != nil {
			return err
		}
		_, _, err = s.queue.EnqueueTx(ctx, tx, KindHomeRestore, snapshotPayload{SnapshotID: n.ID, Before: before.ID,
			Excludes: excludes}, jobs.MaxAttempts(3))
		return err
	})
	return HomeRestore{Snapshot: n, Before: before}, err
}

// homeRestorableTx checks that the user's sync home may be replaced: no
// live server holds its write lease, and no server of theirs whose home
// is a sync home is starting, as it would take the lease.
func (s *Service) homeRestorableTx(ctx context.Context, tx *sql.Tx, userID string) error {
	r, err := s.ensureSyncRowTx(ctx, tx, userID)
	if err != nil {
		return err
	}
	if r.holder != "" {
		holder, err := get(ctx, tx, r.holder)
		switch {
		case errors.Is(err, ErrNotFound):
		case err != nil:
			return err
		case holder.State != StateTerminated:
			return &VolumeStateError{Problem: "the server " + holder.Name + " holds the sync home's write lease; stop or terminate it " +
				"first, so it pushes what it changed"}
		}
	}
	list, err := vmsWhere(ctx, tx, `owner_id = ? AND state IN ('pending', 'provisioning', 'bootstrapping')`, userID)
	if err != nil {
		return err
	}
	cache := versions{}
	for _, v := range list {
		if set, err := s.settings(ctx, cache, v); err == nil && set.Home.Mode == "sync" {
			return &VolumeStateError{Problem: "the server " + v.Name + " is starting with the sync home; try again once it is running"}
		}
	}
	return nil
}

// vmsWhere returns the servers matching where (on the vms table), by id.
func vmsWhere(ctx context.Context, q rowQuerier, where string, args ...any) ([]VM, error) {
	rows, err := q.QueryContext(ctx, `SELECT id FROM vms WHERE `+where+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	out := make([]VM, 0, len(ids))
	for _, id := range ids {
		v, err := get(ctx, q, id)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// homeRestoringTx refuses a create or start of a sync home server of the
// user while their home is being restored from a snapshot.
func homeRestoringTx(ctx context.Context, tx *sql.Tx, userID string) error {
	var restoring sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT restoring_snapshot_id FROM sync_homes WHERE user_id = ?`, userID).Scan(&restoring)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if restoring.Valid {
		return &VolumeStateError{Problem: "your sync home is being restored from a snapshot; try again once it is done"}
	}
	return nil
}

// runHomeRestore copies a snapshot into its owner's sync home: the
// blobs the home lacks from the pool, then the snapshot's manifest as
// the home's, then deletes the home's blobs it no longer names, and
// measures the home. A failed attempt is tried again until the job's
// last; then the home is left as it was, or as the snapshot, with a line
// in the owner's feed. Either way the home is no longer restoring.
func (s *Service) runHomeRestore(ctx context.Context, job jobs.Job) error {
	ctx = audit.WithActor(ctx, audit.System)
	var p snapshotPayload
	if err := job.Decode(&p); err != nil {
		return jobs.Permanent(err)
	}
	n, err := s.GetSnapshot(ctx, p.SnapshotID)
	if err != nil {
		if !errors.Is(err, ErrSnapshotNotFound) {
			return err
		}
		// Deleting a snapshot being restored is refused, so this is a
		// row removed by hand: nothing to restore.
		_, err := s.st.DB().ExecContext(context.WithoutCancel(ctx), `UPDATE sync_homes SET restoring_snapshot_id = NULL
			WHERE restoring_snapshot_id = ?`, p.SnapshotID)
		return err
	}
	unlock := s.lockPool(n.OwnerID)
	err = s.snapshotFirst(ctx, job, p)
	if err == nil {
		err = s.copyIntoHome(ctx, n)
	}
	unlock()
	if err != nil && !lastAttempt(ctx, job, err) {
		return err
	}
	if err == nil {
		s.measureHome(ctx, n.OwnerID, true)
	}
	return s.homeRestored(ctx, n, err)
}

// snapshotFirst takes the snapshot of the home a restore takes before
// it replaces it, p.Before, when it is still being taken. A home with
// nothing pushed after all has nothing to keep: the snapshot is dropped
// and the restore goes on. On the job's last attempt a snapshot that
// failed is dropped, and so is the restore, which never replaces the
// home without it. The caller holds the pool.
func (s *Service) snapshotFirst(ctx context.Context, job jobs.Job, p snapshotPayload) error {
	if p.Before == "" {
		return nil
	}
	before, err := s.GetSnapshot(ctx, p.Before)
	if errors.Is(err, ErrSnapshotNotFound) {
		return nil
	}
	if err != nil || before.State != SnapshotCreating {
		return err
	}
	kept, err := s.copySnapshot(ctx, before, p.Excludes)
	switch {
	case errors.Is(err, errNothingPushed):
		return s.syncSnapshotFailed(ctx, before, err)
	case err != nil:
		err = fmt.Errorf("couldn't snapshot the home before replacing it, so it is unchanged: %w", err)
		if lastAttempt(ctx, job, err) {
			if ferr := s.syncSnapshotFailed(ctx, before, err); ferr != nil {
				return ferr
			}
		}
		return err
	}
	s.measurePool(ctx, before.OwnerID)
	return s.syncSnapshotMade(ctx, before, kept, 0)
}

// copyIntoHome makes the snapshot n its owner's sync home.
func (s *Service) copyIntoHome(ctx context.Context, n Snapshot) error {
	c, err := s.objClient()
	if err != nil {
		return err
	}
	home, snaps := s.syncPrefix(n.OwnerID), s.snapPrefix(n.OwnerID)
	man, err := readManifestAt(ctx, c, snaps+homesync.SnapshotManifestKey(n.ID))
	if err != nil {
		return err
	}
	have, err := listHashes(ctx, c, home)
	if err != nil {
		return err
	}
	want := man.Hashes()
	for h := range want {
		if _, ok := have[h]; ok {
			continue
		}
		if err := c.Copy(ctx, snaps+homesync.BlobKey(h), home+homesync.BlobKey(h)); err != nil {
			return err
		}
	}
	man.VMID, man.PushedAt = "", s.clock.Now().UTC()
	body, err := json.Marshal(man)
	if err != nil {
		return err
	}
	if err := c.Put(ctx, home+homesync.ManifestKey, body); err != nil {
		return err
	}
	for h := range have {
		if _, ok := want[h]; !ok {
			if err := c.Delete(ctx, home+homesync.BlobKey(h)); err != nil {
				return err
			}
		}
	}
	return nil
}

// homeRestored ends a sync home's restore from n, which failed with
// cause unless it is nil, with a line in the owner's feed.
func (s *Service) homeRestored(ctx context.Context, n Snapshot, cause error) error {
	ctx = context.WithoutCancel(ctx)
	return s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		now := s.clock.Now().UTC()
		if _, err := tx.ExecContext(ctx, `UPDATE sync_homes SET restoring_snapshot_id = NULL, updated_at = ? WHERE user_id = ?`,
			now, n.OwnerID); err != nil {
			return err
		}
		t := homeTarget(n.OwnerID, n.OwnerName)
		e := activity.Entry{Kind: activity.KindLifecycle, Action: "home.restored", OwnerID: n.OwnerID, TargetType: t.Type,
			TargetID: t.ID, TargetName: t.Name, Summary: "sync home restored from snapshot " + n.ID}
		if cause != nil {
			e.Action, e.Summary = "home.restore_fail", "sync home restore from snapshot "+n.ID+" failed: "+Printable(cause.Error(), 512)
		} else if _, err := tx.ExecContext(ctx, `UPDATE sync_homes SET last_push_at = ?, last_push_vm_id = NULL WHERE user_id = ?`,
			now, n.OwnerID); err != nil {
			return err
		}
		return record(e)
	})
}
