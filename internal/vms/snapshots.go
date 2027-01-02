package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
)

// Snapshots (§7.29). A snapshot is of a home or data volume and belongs
// to the volume's owner, whoever took it: the owner or an admin on
// demand (TakeSnapshot), or the template's schedule (snapshots.go's
// RunSnapshots). It is recorded as creating in the transaction that
// checks the owner's storage quota, counted at the source volume's size,
// and a job has the provider take it (snapshot-create, resource
// snapshot:<id>); the size the provider reports, when it reports one,
// then counts instead. A snapshot outlives its volume, until the owner
// or an admin deletes it, or snapshots.keep prunes it when it was
// scheduled. Every id sent to the provider comes from the rows: a
// snapshot's provider id from its row, the volume's from the volume's.
//
// A snapshot restores into a new volume (RestoreSnapshot): a data volume
// for a server name, which a create of that name then reattaches, or
// the owner's home where they have none. A create's data volume can
// also come from one (cloning, CreateRequest.DataSnapshot), as can every
// new data volume of a template (data_seed.snapshot), and a
// snapshot_copy home: planned volumes carry SourceSnapshotID, and the
// create job makes them with volume-from-snapshot.
//
// A sync home (§7.9.5) lives in object storage and has no volume: its
// snapshots (Source SnapshotSync) are copies within object storage,
// taken, restored and deleted by syncsnap.go through the same rows,
// jobs and routes.

// Snapshot states.
const (
	SnapshotCreating  = "creating"
	SnapshotAvailable = "available"
	SnapshotDeleting  = "deleting"
	// SnapshotLost is a snapshot whose snapshot-create was called but
	// whose answer never came: the provider may have made it. It isn't
	// counted toward storage, can't be restored, and is kept until
	// deleted, which deletes whatever the provider made.
	SnapshotLost = "lost"
)

// Snapshot job kinds.
const (
	// KindSnapshotCreate has the provider take a snapshot.
	KindSnapshotCreate = "snapshot.create"
	// KindSnapshotDelete has the provider delete a snapshot, retrying
	// until it succeeds (§7.34.2).
	KindSnapshotDelete = "snapshot.delete"
	// KindVolumeRestore has the provider make a restore's new volume.
	KindVolumeRestore = "volume.restore"
)

// LabelSnapshot names a snapshot on the provider's resources (§7.1.4).
const LabelSnapshot = "tidepool.snapshot"

// Snapshot sources.
const (
	// SnapshotVolume is a snapshot of a block volume, by the provider.
	SnapshotVolume = "volume"
	// SnapshotSync is a snapshot of a sync home, in object storage.
	SnapshotSync = "sync"
)

// Snapshot is a snapshot of a volume or of a sync home.
type Snapshot struct {
	ID string
	// Source is SnapshotVolume or SnapshotSync.
	Source string
	// VolumeID is the volume it was taken of, which may be gone; "" for
	// a sync home's.
	VolumeID  string
	OwnerID   string
	OwnerName string
	// Kind, VMName, ProviderID and Region are the source volume's.
	Kind               string
	VMName             string
	ProviderID         string
	Region             string
	ProviderSnapshotID string
	// SourceSizeBytes is the source volume's size when it was taken, the
	// least a restore makes.
	SourceSizeBytes int64
	// SizeBytes is what the storage quota counts: the size the provider
	// reported when SizeReported, else SourceSizeBytes.
	SizeBytes    int64
	SizeReported bool
	State        string
	// Scheduled is a snapshot the template's schedule took.
	Scheduled bool
	// CreatedBy is the user who took it on demand, "" for the schedule,
	// and CreatedByName their username.
	CreatedBy     string
	CreatedByName string
	// Error is why it is lost, safe to show.
	Error string
	// Note says why Tidepool took it itself, as a sync home's restore
	// takes one first ("before restore of <id>"); "" otherwise.
	Note string
	// BeforeRestore marks that snapshot of a sync home: its last few are
	// kept (keepBeforeRestore).
	BeforeRestore bool
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// ErrSnapshotNotFound means there is no such snapshot, or the caller
// can't see it.
var ErrSnapshotNotFound = errors.New("vms: no such snapshot")

const snapshotColumns = `n.id, n.volume_id, n.owner_id, coalesce(u.username, ''), n.kind, coalesce(n.vm_name, ''), n.provider_id,
	n.region, coalesce(n.provider_snapshot_id, ''), n.source_size_bytes, n.size_bytes, n.size_reported, n.state, n.scheduled,
	coalesce(n.created_by, ''), coalesce(c.username, ''), coalesce(n.error, ''), n.created_at, n.updated_at, n.source, coalesce(n.note, ''), n.before_restore`

const snapshotFrom = ` FROM snapshots n LEFT JOIN users u ON u.id = n.owner_id LEFT JOIN users c ON c.id = n.created_by`

func querySnapshots(ctx context.Context, q querier, where string, args ...any) ([]Snapshot, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+snapshotColumns+snapshotFrom+` WHERE `+where+` ORDER BY n.created_at DESC, n.rowid DESC`, args...)
	if err != nil {
		return nil, fmt.Errorf("vms: reading snapshots: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Snapshot
	for rows.Next() {
		var n Snapshot
		if err := rows.Scan(&n.ID, &n.VolumeID, &n.OwnerID, &n.OwnerName, &n.Kind, &n.VMName, &n.ProviderID, &n.Region,
			&n.ProviderSnapshotID, &n.SourceSizeBytes, &n.SizeBytes, &n.SizeReported, &n.State, &n.Scheduled, &n.CreatedBy,
			&n.CreatedByName, &n.Error, &n.CreatedAt, &n.UpdatedAt, &n.Source, &n.Note, &n.BeforeRestore); err != nil {
			return nil, fmt.Errorf("vms: reading snapshots: %w", err)
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// Snapshots returns the owner's snapshots, newest first.
func (s *Service) Snapshots(ctx context.Context, ownerID string) ([]Snapshot, error) {
	return querySnapshots(ctx, s.st.ReadDB(), `n.owner_id = ?`, ownerID)
}

// VolumeSnapshots returns the snapshots taken of the volume, newest
// first.
func (s *Service) VolumeSnapshots(ctx context.Context, volumeID string) ([]Snapshot, error) {
	return querySnapshots(ctx, s.st.ReadDB(), `n.volume_id = ?`, volumeID)
}

// GetSnapshot returns the snapshot with the id.
func (s *Service) GetSnapshot(ctx context.Context, id string) (Snapshot, error) {
	return getSnapshot(ctx, s.st.ReadDB(), id)
}

func getSnapshot(ctx context.Context, q querier, id string) (Snapshot, error) {
	list, err := querySnapshots(ctx, q, `n.id = ?`, id)
	if err != nil {
		return Snapshot{}, err
	}
	if len(list) == 0 {
		return Snapshot{}, ErrSnapshotNotFound
	}
	return list[0], nil
}

// latestSnapshotTx returns the volume's newest available snapshot, nil
// when it has none.
func latestSnapshotTx(ctx context.Context, q querier, volumeID string) (*Snapshot, error) {
	list, err := querySnapshots(ctx, q, `n.volume_id = ? AND n.state = 'available'`, volumeID)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// snapshotTarget is a snapshot's audit target.
func snapshotTarget(n Snapshot) audit.Target {
	if n.Source == SnapshotSync {
		return audit.Target{Type: "snapshot", ID: n.ID, Name: "snapshot of sync home"}
	}
	name := "home"
	if n.Kind == VolumeData {
		name = "data volume of " + n.VMName
	}
	return audit.Target{Type: "snapshot", ID: n.ID, Name: "snapshot of " + name + " in " + n.Region}
}

// snapshotResource is a snapshot's provider resource (§7.3.2).
func snapshotResource(id string) string { return "snapshot:" + id }

// snapshotPayload is the snapshot jobs' payload. Keep is how many
// scheduled snapshots of the volume a scheduled one keeps once it
// succeeds; 0 for an on-demand one.
type snapshotPayload struct {
	SnapshotID string `json:"snapshot_id"`
	Keep       int    `json:"keep,omitempty"`
	// Excludes are the patterns a sync home's snapshot leaves out.
	Excludes []string `json:"excludes,omitempty"`
	// Before is the snapshot a sync home's restore takes of the home
	// first.
	Before string `json:"before,omitempty"`
}

// volumePayload is the volume jobs' payload.
type volumePayload struct {
	VolumeID string `json:"volume_id"`
}

// registerSnapshots registers the snapshot and volume jobs on the queue.
func (s *Service) registerSnapshots() {
	s.queue.Register(KindSnapshotCreate, s.runSnapshotCreate, jobs.AttemptTimeout(AttemptTimeout))
	s.queue.Register(KindSnapshotDelete, s.runSnapshotDelete, jobs.AttemptTimeout(AttemptTimeout))
	s.queue.Register(KindVolumeRestore, s.sweptOnCancel(s.runVolumeRestore, s.sweepVolumeRestores), jobs.AttemptTimeout(AttemptTimeout))
	s.queue.Register(KindVolumeDelete, s.runVolumeDelete, jobs.AttemptTimeout(AttemptTimeout))
	s.registerSyncSnapshots()
	s.queue.Register(KindHomeTransfer, s.runHomeTransfer, jobs.AttemptTimeout(snapshotTimeout))
}

// TakeSnapshot takes a snapshot of the volume on demand, for the actor
// in ctx: the volume's owner or an admin (the caller checks who may).
// It answers the snapshot as creating; a job has the provider take it.
// Audited as snapshot.create.
func (s *Service) TakeSnapshot(ctx context.Context, volumeID string) (Snapshot, error) {
	var n Snapshot
	err := s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		vol, err := getVolume(ctx, tx, volumeID)
		if err != nil {
			return err
		}
		n, err = s.takeSnapshotTx(ctx, tx, vol, 0)
		return err
	})
	return n, err
}

// takeSnapshotTx records a snapshot of the volume as creating, checking
// the owner's storage quota, and enqueues the job that takes it. keep is
// a scheduled snapshot's snapshots.keep, 0 for one on demand.
func (s *Service) takeSnapshotTx(ctx context.Context, tx *sql.Tx, vol Volume, keep int) (Snapshot, error) {
	switch {
	case vol.Scratch:
		return Snapshot{}, &VolumeStateError{Problem: "the volume is a copy of a home, never written back; snapshot the home itself"}
	case vol.ProviderVolumeID == "" || vol.State == VolumeLost:
		return Snapshot{}, &VolumeStateError{Problem: "the volume is " + vol.State + "; only a volume the provider made can be snapshotted"}
	case busy(vol.State):
		return Snapshot{}, &VolumeStateError{Problem: "the volume is " + vol.State + "; try again once it is done"}
	}
	if err := reachableTx(ctx, tx, "volume", vol.ProviderID); err != nil {
		return Snapshot{}, err
	}
	var pending int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM snapshots WHERE volume_id = ? AND state = 'creating'`, vol.ID).
		Scan(&pending); err != nil {
		return Snapshot{}, err
	}
	if pending > 0 {
		return Snapshot{}, &VolumeStateError{Problem: "a snapshot of the volume is being taken; try again once it is done"}
	}
	if s.quotas != nil {
		if err := s.quotas.CheckStorageTx(ctx, tx, vol.OwnerID, vol.SizeBytes); err != nil {
			return Snapshot{}, err
		}
	}
	now := s.clock.Now().UTC()
	n := Snapshot{ID: newID(), VolumeID: vol.ID, OwnerID: vol.OwnerID, OwnerName: vol.OwnerName, Kind: vol.Kind, VMName: vol.VMName,
		ProviderID: vol.ProviderID, Region: vol.Region, SourceSizeBytes: vol.SizeBytes, SizeBytes: vol.SizeBytes,
		State: SnapshotCreating, Scheduled: keep > 0, CreatedAt: now, UpdatedAt: now}
	if a := audit.ActorFrom(ctx); keep == 0 && (a.Kind == audit.KindUser || a.Kind == audit.KindToken) {
		n.CreatedBy, n.CreatedByName = a.ID, a.Name
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO snapshots (id, volume_id, owner_id, kind, vm_name, provider_id, region,
		source_size_bytes, size_bytes, state, scheduled, created_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, n.ID, n.VolumeID, n.OwnerID, n.Kind, nullStr(n.VMName), n.ProviderID,
		n.Region, n.SourceSizeBytes, n.SizeBytes, n.State, n.Scheduled, nullStr(n.CreatedBy), now, now); err != nil {
		return Snapshot{}, err
	}
	details := map[string]any{"volume": vol.ID, "scheduled": n.Scheduled, "source_size": config.FormatSize(vol.SizeBytes)}
	if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "snapshot.create", Target: snapshotTarget(n), Details: details}); err != nil {
		return Snapshot{}, err
	}
	_, _, err := s.queue.EnqueueTx(ctx, tx, KindSnapshotCreate, snapshotPayload{SnapshotID: n.ID, Keep: keep}, jobs.RetryForever())
	return n, err
}

// providerNameOf is the name the provider with the id is called by.
func (s *Service) providerNameOf(ctx context.Context, providerID string) (string, error) {
	in, err := s.provs.Get(ctx, providerID)
	if name, declared := strings.CutPrefix(providerID, providers.ConfigIDPrefix); declared && errors.Is(err, providers.ErrNotFound) {
		return "", jobs.Safe(errors.New("the configuration file no longer declares the provider " + name + "; declare it again to go on"))
	}
	if err != nil {
		return "", jobs.Safe(errors.New("the provider " + providerID + " doesn't exist"))
	}
	return in.Name, nil
}

// callFor calls the provider with the id for the resource, holding the
// job while the provider is degraded (§7.34.4), with check run right before
// the provider is called, if any.
func (s *Service) callFor(ctx context.Context, providerID, region, resource string, req providers.Request,
	check func(context.Context) error) (providers.Response, error) {
	name, err := s.providerNameOf(ctx, providerID)
	if err != nil {
		return providers.Response{}, err
	}
	req.Region = region
	resp, err := s.provs.CallChecked(ctx, name, resource, req, check)
	if errors.Is(err, providers.ErrDegraded) {
		return resp, fmt.Errorf("%w: %w", jobs.Hold(name), err)
	}
	return resp, err
}

// runSnapshotCreate has the provider take the snapshot. A failed call
// is tried again until the job's last attempt, which ends it with a line
// in the owner's feed: it is dropped when no attempt can have taken it,
// and lost when one may have (callMarked). A provider that can't take
// snapshots ends it at once. A scheduled snapshot that succeeds prunes
// the volume's oldest scheduled ones past its keep.
func (s *Service) runSnapshotCreate(ctx context.Context, job jobs.Job) error {
	ctx = audit.WithActor(ctx, audit.System)
	var p snapshotPayload
	if err := job.Decode(&p); err != nil {
		return jobs.Permanent(err)
	}
	n, err := s.GetSnapshot(ctx, p.SnapshotID)
	if errors.Is(err, ErrSnapshotNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if n.State != SnapshotCreating {
		return nil
	}
	if n.Source == SnapshotSync {
		return s.runSyncSnapshotCreate(ctx, job, n, p)
	}
	vol, err := s.GetVolume(ctx, n.VolumeID)
	if err != nil && !errors.Is(err, ErrVolumeNotFound) {
		return err
	}
	if err != nil || vol.ProviderVolumeID == "" {
		return s.snapshotFailed(ctx, n, "its volume is gone")
	}
	req := providers.Request{Mode: providers.ModeSnapshotCreate,
		Labels: map[string]string{LabelInstallation: s.installation, LabelSnapshot: n.ID, LabelVolume: vol.ID},
		Volume: &providers.Volume{ID: vol.ProviderVolumeID, Kind: vol.Kind, SizeBytes: vol.SizeBytes}}
	resp, err := s.callMarked(ctx, "snapshots", n.ID, func(mark func(context.Context) error) (providers.Response, error) {
		return s.callFor(ctx, n.ProviderID, n.Region, snapshotResource(n.ID), req, mark)
	})
	if _, held := jobs.IsHold(err); held {
		return err
	}
	if err != nil {
		msg := err.Error()
		if errors.Is(err, providers.ErrUnsupported) {
			msg = "the provider can't take snapshots"
		} else if !restoreGiveUp(ctx, job, err) {
			return err
		}
		return s.snapshotFailed(ctx, n, msg)
	}
	var res providers.SnapshotResult
	_ = resp.Decode(&res)
	return s.snapshotMade(ctx, n, res, p.Keep)
}

// snapshotMade records the snapshot the provider took, at the size it
// reported, else the source volume's (§7.29), and prunes the volume's
// scheduled snapshots past keep.
func (s *Service) snapshotMade(ctx context.Context, n Snapshot, res providers.SnapshotResult, keep int) error {
	ctx = context.WithoutCancel(ctx)
	return s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		size, reported := n.SourceSizeBytes, false
		if res.SizeBytes > 0 {
			size, reported = res.SizeBytes, true
		}
		if _, err := tx.ExecContext(ctx, `UPDATE snapshots SET provider_snapshot_id = ?, state = 'available', size_bytes = ?,
			size_reported = ?, error = NULL, updated_at = ? WHERE id = ? AND state = 'creating'`,
			res.SnapshotID, size, reported, s.clock.Now().UTC(), n.ID); err != nil {
			return err
		}
		if err := record(s.snapshotEntry(n, "snapshot.available", "snapshot taken ("+config.FormatSize(size)+")")); err != nil {
			return err
		}
		if keep == 0 {
			return nil
		}
		return s.pruneTx(ctx, tx, n, keep)
	})
}

// pruneTx deletes the available scheduled snapshots of of's volume, or
// of its owner's sync home, past the newest keep (snapshots.keep), or,
// for a sync home's snapshot taken before a restore, the home's
// snapshots taken before a restore past the newest keep, audited as
// snapshot.delete by the system with the reason keep. One a volume or
// the home is being restored from is kept until a later prune.
func (s *Service) pruneTx(ctx context.Context, tx *sql.Tx, of Snapshot, keep int) error {
	where, arg := `n.volume_id = ? AND n.source = 'volume' AND n.scheduled = 1`, of.VolumeID
	switch {
	case of.Source == SnapshotSync && of.BeforeRestore:
		where, arg = `n.owner_id = ? AND n.source = 'sync' AND n.before_restore = 1`, of.OwnerID
	case of.Source == SnapshotSync:
		where, arg = `n.owner_id = ? AND n.source = 'sync' AND n.scheduled = 1`, of.OwnerID
	}
	list, err := querySnapshots(ctx, tx, where+` AND n.state = 'available'`, arg)
	if err != nil {
		return err
	}
	if len(list) <= keep {
		return nil
	}
	restoring, err := tx.QueryContext(ctx, `SELECT DISTINCT source_snapshot_id FROM volumes WHERE state = 'creating'
		AND source_snapshot_id IS NOT NULL UNION SELECT restoring_snapshot_id FROM sync_homes WHERE restoring_snapshot_id IS NOT NULL
		UNION SELECT sync_copy_snapshot_id FROM vms WHERE sync_copy_snapshot_id IS NOT NULL AND state IN ('provisioning', 'bootstrapping')`)
	if err != nil {
		return err
	}
	inUse := map[string]bool{}
	for restoring.Next() {
		var id string
		if err := restoring.Scan(&id); err != nil {
			_ = restoring.Close()
			return err
		}
		inUse[id] = true
	}
	if err := errors.Join(restoring.Err(), restoring.Close()); err != nil {
		return err
	}
	for _, n := range list[keep:] {
		if inUse[n.ID] {
			continue
		}
		if err := s.deleteSnapshotTx(ctx, tx, n, "keep"); err != nil {
			return err
		}
	}
	return nil
}

// snapshotFailed records a snapshot the provider didn't take: dropped
// when it made nothing, lost when it may have, with a line in the
// owner's feed. One that is no longer being taken stays as it is.
func (s *Service) snapshotFailed(ctx context.Context, n Snapshot, msg string) error {
	ctx = context.WithoutCancel(ctx)
	return s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		making, lost, err := unmadeTx(ctx, tx, "snapshots", n.ID)
		if err != nil || !making {
			return err
		}
		if lost {
			if _, err := tx.ExecContext(ctx, `UPDATE snapshots SET state = 'lost', error = ?, updated_at = ? WHERE id = ?`,
				ErrorSnapshotLost+": "+msg, s.clock.Now().UTC(), n.ID); err != nil {
				return err
			}
		} else if _, err := tx.ExecContext(ctx, `DELETE FROM snapshots WHERE id = ?`, n.ID); err != nil {
			return err
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "snapshot.fail", Target: snapshotTarget(n),
			Details: map[string]any{"error": msg, "lost": lost}}); err != nil {
			return err
		}
		return record(s.snapshotEntry(n, "snapshot.fail", "snapshot failed: "+msg))
	})
}

// ErrorSnapshotLost begins a lost snapshot's error.
const ErrorSnapshotLost = "the provider was asked to take it, but failed or didn't answer; it may exist at the provider, or not. Deleting it deletes what is there"

// snapshotEntry is a feed line about the snapshot, for its owner.
func (s *Service) snapshotEntry(n Snapshot, action, summary string) activity.Entry {
	t := snapshotTarget(n)
	return activity.Entry{Kind: activity.KindLifecycle, Action: action, OwnerID: n.OwnerID, TargetType: t.Type, TargetID: t.ID,
		TargetName: t.Name, Summary: summary}
}

// DeleteSnapshot deletes the snapshot, for the actor in ctx: its owner
// or an admin (the caller checks who may). It answers the snapshot as
// deleting; a job deletes it at the provider and then its row. Audited
// as snapshot.delete.
func (s *Service) DeleteSnapshot(ctx context.Context, id string) (Snapshot, error) {
	var n Snapshot
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if n, err = getSnapshot(ctx, tx, id); err != nil {
			return err
		}
		if n.State == SnapshotCreating || n.State == SnapshotDeleting {
			return &VolumeStateError{Problem: "the snapshot is " + n.State + "; try again once it is done"}
		}
		if err := reachableTx(ctx, tx, "snapshot", n.ProviderID); err != nil {
			return err
		}
		var restoring int
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM volumes WHERE source_snapshot_id = ? AND state = 'creating') +
			(SELECT count(*) FROM sync_homes WHERE restoring_snapshot_id = ?) +
			(SELECT count(*) FROM vms WHERE sync_copy_snapshot_id = ? AND state IN ('provisioning', 'bootstrapping'))`, id, id, id).
			Scan(&restoring); err != nil {
			return err
		}
		if restoring > 0 {
			return &VolumeStateError{Problem: "a volume, a sync home or a server's copy is being restored from the snapshot; try again once it is done"}
		}
		if err := s.deleteSnapshotTx(ctx, tx, n, "user"); err != nil {
			return err
		}
		n.State = SnapshotDeleting
		return nil
	})
	return n, err
}

// deleteSnapshotTx marks the snapshot deleting, audited as
// snapshot.delete with reason, and enqueues the job that deletes it,
// which retries until it succeeds.
func (s *Service) deleteSnapshotTx(ctx context.Context, tx *sql.Tx, n Snapshot, reason string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE snapshots SET state = 'deleting', updated_at = ? WHERE id = ?`,
		s.clock.Now().UTC(), n.ID); err != nil {
		return err
	}
	if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "snapshot.delete", Target: snapshotTarget(n),
		Details: map[string]any{"reason": reason, "scheduled": n.Scheduled}}); err != nil {
		return err
	}
	_, _, err := s.queue.EnqueueTx(ctx, tx, KindSnapshotDelete, snapshotPayload{SnapshotID: n.ID}, jobs.RetryForever())
	return err
}

// runSnapshotDelete has the provider delete the snapshot, then removes
// its row. A provider that can't delete snapshots leaves it available,
// with an error.
func (s *Service) runSnapshotDelete(ctx context.Context, job jobs.Job) error {
	ctx = audit.WithActor(ctx, audit.System)
	var p snapshotPayload
	if err := job.Decode(&p); err != nil {
		return jobs.Permanent(err)
	}
	n, err := s.GetSnapshot(ctx, p.SnapshotID)
	if errors.Is(err, ErrSnapshotNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if n.State != SnapshotDeleting {
		return nil
	}
	if n.Source == SnapshotSync {
		return s.runSyncSnapshotDelete(ctx, n)
	}
	_, err = s.callFor(ctx, n.ProviderID, n.Region, snapshotResource(n.ID), providers.Request{Mode: providers.ModeSnapshotDelete,
		SnapshotID: n.ProviderSnapshotID, Labels: map[string]string{LabelInstallation: s.installation, LabelSnapshot: n.ID}}, nil)
	wctx := context.WithoutCancel(ctx)
	if errors.Is(err, providers.ErrUnsupported) {
		_, err := s.st.DB().ExecContext(wctx, `UPDATE snapshots SET state = CASE WHEN provider_snapshot_id IS NULL THEN 'lost'
			ELSE 'available' END, error = ?, updated_at = ? WHERE id = ?`, "the provider can't delete snapshots",
			s.clock.Now().UTC(), n.ID)
		return err
	}
	if err != nil {
		return err
	}
	_, err = s.st.DB().ExecContext(wctx, `DELETE FROM snapshots WHERE id = ?`, n.ID)
	return err
}

// RestoreCheck is what a snapshot must be to restore into a new volume
// of UserID in ProviderID and Region (§7.29).
type RestoreCheck struct {
	UserID     string
	ProviderID string
	Region     string
	// Kind, when set, is the kind of volume the snapshot must be of.
	Kind string
	// AdminOwned also allows an admin's snapshot, as a template's seed
	// snapshot is.
	AdminOwned bool
	// Seed words the problems for a template's seed snapshot.
	Seed bool
	// Field, when set, makes a problem an *InvalidError naming it, for a
	// create; otherwise a problem is a *VolumeStateError, and a snapshot
	// the user can't use is ErrSnapshotNotFound.
	Field string
}

// RestorableSnapshotTx returns the snapshot with the id when it can be
// restored into a new volume as c says: it is available, the user's own
// (or, with c.AdminOwned, an admin's; data volumes shared with the user
// (§7.17) will join here), of c.Kind, and in c's provider and region.
// Planning code uses it before setting a new volume's SourceSnapshotID.
func (s *Service) RestorableSnapshotTx(ctx context.Context, q querier, id string, c RestoreCheck) (Snapshot, error) {
	problem := func(msg string) error {
		if c.Field != "" {
			return &InvalidError{Field: c.Field, Problem: msg}
		}
		return &VolumeStateError{Problem: msg}
	}
	what := "the snapshot"
	if c.Seed {
		what = "the template's data seed snapshot " + id
		if c.Kind == VolumeHome {
			what = "the template's home seed snapshot " + id
		}
	}
	n, err := getSnapshot(ctx, q, id)
	if err == nil && !s.usableBy(ctx, q, n, c) {
		err = ErrSnapshotNotFound
	}
	switch {
	case errors.Is(err, ErrSnapshotNotFound) && c.Field != "":
		return Snapshot{}, problem(what + " doesn't exist, or isn't one you may use")
	case err != nil:
		return Snapshot{}, err
	case n.State != SnapshotAvailable:
		return Snapshot{}, problem(what + " is " + n.State + "; only an available snapshot can be restored")
	case n.Source == SnapshotSync:
		return Snapshot{}, problem(what + " is of a sync home; it restores only into that sync home, not a volume")
	case n.ProviderID != c.ProviderID || n.Region != c.Region:
		provider := n.ProviderID
		if in, err := s.provs.Get(ctx, n.ProviderID); err == nil {
			provider = in.Name
		}
		return Snapshot{}, problem(fmt.Sprintf("%s is on provider %s in region %s; snapshots stay where they were taken",
			what, provider, n.Region))
	case c.Kind != "" && n.Kind != c.Kind:
		return Snapshot{}, problem(what + " is of a " + volumeLabel(n.Kind) + ", not a " + volumeLabel(c.Kind))
	}
	return n, nil
}

// usableBy reports whether the user may restore the snapshot: it is
// theirs, or, when c allows it, an admin's. This is where data volumes
// shared with the user (§7.17) join, once sharing exists.
func (s *Service) usableBy(ctx context.Context, q querier, n Snapshot, c RestoreCheck) bool {
	if n.OwnerID == c.UserID {
		return true
	}
	if !c.AdminOwned {
		return false
	}
	rows, err := q.QueryContext(ctx, `SELECT 1 FROM users WHERE id = ? AND role = 'admin'`, n.OwnerID)
	if err != nil {
		return false
	}
	defer func() { _ = rows.Close() }()
	return rows.Next()
}

// RestoreRequest is a restore into a new volume (§7.29).
type RestoreRequest struct {
	// Kind is the new volume's: data (the default) or home.
	Kind string
	// Name is the server name a new data volume belongs to.
	Name string
	// Size is the new volume's size, at least the snapshot's source
	// size, which 0 takes.
	Size int64
}

// RestoreSnapshot restores the snapshot into a new volume of its owner,
// in its provider and region, for the actor in ctx (the caller checks
// who may): a data volume for r.Name, or the owner's home where they
// have none. It answers the volume as creating, unattached; a job has
// the provider make it (volume-from-snapshot). A new data volume expires
// the global data.expiry after it is made unless a server takes it.
// Audited as snapshot.restore.
func (s *Service) RestoreSnapshot(ctx context.Context, id string, r RestoreRequest) (Volume, error) {
	if r.Kind == "" {
		r.Kind = VolumeData
	}
	switch {
	case r.Kind != VolumeData && r.Kind != VolumeHome:
		return Volume{}, &InvalidError{Field: "kind", Problem: "must be data or home"}
	case r.Kind == VolumeData && !ValidName(r.Name):
		return Volume{}, &InvalidError{Field: "name", Problem: "must be the server name the data volume is for: at most 32 lowercase " +
			"letters, digits and hyphens, starting with a letter or digit and not ending with a hyphen"}
	case r.Kind == VolumeHome && r.Name != "":
		return Volume{}, &InvalidError{Field: "name", Problem: "a home belongs to its user, not a server name"}
	case r.Size < 0 || r.Size > MaxVolumeSize:
		return Volume{}, &InvalidError{Field: "size", Problem: "must be at most " + config.FormatSize(MaxVolumeSize)}
	}
	var vol Volume
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		n, err := getSnapshot(ctx, tx, id)
		if err != nil {
			return err
		}
		if n, err = s.RestorableSnapshotTx(ctx, tx, id, RestoreCheck{UserID: n.OwnerID, ProviderID: n.ProviderID,
			Region: n.Region}); err != nil {
			return err
		}
		if err := reachableTx(ctx, tx, "snapshot", n.ProviderID); err != nil {
			return err
		}
		size := max(r.Size, n.SourceSizeBytes)
		if r.Size != 0 && r.Size < n.SourceSizeBytes {
			return &InvalidError{Field: "size", Problem: "must be at least the snapshot's source size, " + config.FormatSize(n.SourceSizeBytes)}
		}
		where, args := `o.kind = 'home' AND o.owner_id = ? AND o.provider_id = ? AND o.region = ? AND `+liveVolume,
			[]any{n.OwnerID, n.ProviderID, n.Region}
		taken := "you have a home volume in " + n.Region + "; delete it first to restore a home"
		if r.Kind == VolumeData {
			where = `o.kind = 'data' AND o.owner_id = ? AND o.vm_name = ? AND o.provider_id = ? AND o.region = ? AND ` + liveVolume
			args = []any{n.OwnerID, r.Name, n.ProviderID, n.Region}
			taken = "the server name " + r.Name + " has a data volume in " + n.Region + "; delete it or use another name"
		}
		if found, err := queryVolumes(ctx, tx, where, args...); err != nil {
			return err
		} else if len(found) > 0 {
			return &VolumeStateError{Problem: taken}
		}
		if s.quotas != nil {
			if err := s.quotas.CheckStorageTx(ctx, tx, n.OwnerID, size); err != nil {
				return err
			}
		}
		now := s.clock.Now().UTC()
		vol = Volume{ID: newID(), Kind: r.Kind, OwnerID: n.OwnerID, OwnerName: n.OwnerName, VMName: r.Name, ProviderID: n.ProviderID,
			Region: n.Region, SizeBytes: size, State: VolumeCreating, SourceSnapshotID: n.ID, CreatedAt: now, UpdatedAt: now}
		if _, err := tx.ExecContext(ctx, `INSERT INTO volumes (id, kind, owner_id, vm_name, provider_id, region, size_bytes, state,
			source_snapshot_id, seeded_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			vol.ID, vol.Kind, vol.OwnerID, nullStr(vol.VMName), vol.ProviderID, vol.Region, vol.SizeBytes, vol.State, n.ID,
			seededAt(vol, now), now, now); err != nil {
			return err
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "snapshot.restore", Target: snapshotTarget(n),
			Details: map[string]any{"volume": vol.ID, "kind": vol.Kind, "vm_name": vol.VMName, "size": config.FormatSize(size)}}); err != nil {
			return err
		}
		_, _, err = s.queue.EnqueueTx(ctx, tx, KindVolumeRestore, volumePayload{VolumeID: vol.ID}, jobs.RetryForever())
		return err
	})
	if err != nil {
		return Volume{}, err
	}
	return s.GetVolume(ctx, vol.ID)
}

// runVolumeRestore has the provider make a restore's new volume from
// its snapshot, which must still be available. A failed call is tried
// again until the job's last attempt, which ends it with a line in the
// owner's feed: the volume is dropped when no attempt can have made it,
// and lost when one may have (callMarked). A data volume no server has
// taken expires the global data.expiry after it is made.
func (s *Service) runVolumeRestore(ctx context.Context, job jobs.Job) error {
	ctx = audit.WithActor(ctx, audit.System)
	var p volumePayload
	if err := job.Decode(&p); err != nil {
		return jobs.Permanent(err)
	}
	vol, err := s.GetVolume(ctx, p.VolumeID)
	if errors.Is(err, ErrVolumeNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if vol.State != VolumeCreating || vol.AttachedVMID != "" {
		return nil
	}
	n, err := s.GetSnapshot(ctx, vol.SourceSnapshotID)
	if err != nil && !errors.Is(err, ErrSnapshotNotFound) {
		return err
	}
	if err != nil || n.ProviderSnapshotID == "" || n.State != SnapshotAvailable {
		return s.restoreFailed(ctx, vol, "its snapshot is gone")
	}
	req := providers.Request{Mode: providers.ModeVolumeFromSnapshot, SnapshotID: n.ProviderSnapshotID,
		Labels: map[string]string{LabelInstallation: s.installation, LabelVolume: vol.ID},
		Volume: &providers.Volume{Kind: vol.Kind, SizeBytes: vol.SizeBytes}}
	resp, err := s.callMarked(ctx, "volumes", vol.ID, func(mark func(context.Context) error) (providers.Response, error) {
		return s.callFor(ctx, vol.ProviderID, vol.Region, volumeResource(vol.ID), req, mark)
	})
	if _, held := jobs.IsHold(err); held {
		return err
	}
	if err != nil {
		msg := err.Error()
		if errors.Is(err, providers.ErrUnsupported) {
			msg = "the provider can't make a volume from a snapshot"
		} else if !restoreGiveUp(ctx, job, err) {
			return err
		}
		return s.restoreFailed(ctx, vol, msg)
	}
	var res providers.VolumeResult
	_ = resp.Decode(&res)
	wctx := context.WithoutCancel(ctx)
	return s.feed.Tx(wctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		now := s.clock.Now().UTC()
		var rate any
		if r, ok := s.volumeRate(vol, res.VolumeID, resp); ok {
			rate = r
		}
		var expires any
		if vol.Kind == VolumeData && vol.AttachedVMID == "" {
			expires = now.Add(s.cfg().Defaults.Data.Expiry.Std())
		}
		if _, err := tx.ExecContext(wctx, `UPDATE volumes SET provider_volume_id = ?, state = 'available', monthly_cents = ?,
			accrued_at = ?, delete_after = ?, updated_at = ? WHERE id = ?`, res.VolumeID, rate, now, expires, now, vol.ID); err != nil {
			return err
		}
		vol.ProviderVolumeID = res.VolumeID
		if err := s.rec.RecordTx(wctx, tx, audit.Entry{Action: "volume.create", Target: volumeTarget(vol),
			Details: map[string]any{"kind": vol.Kind, "size": config.FormatSize(vol.SizeBytes), "provider_volume_id": res.VolumeID,
				"snapshot": n.ID}}); err != nil {
			return err
		}
		return record(s.volumeEntry(vol, "volume.create", "restored from snapshot "+n.ID))
	})
}

// restoreFailed records a restore the provider didn't make: the volume
// is dropped when it made nothing, and kept as lost when it may have. One
// that is no longer being made stays as it is.
func (s *Service) restoreFailed(ctx context.Context, vol Volume, msg string) error {
	ctx = context.WithoutCancel(ctx)
	return s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		making, lost, err := unmadeTx(ctx, tx, "volumes", vol.ID)
		if err != nil || !making {
			return err
		}
		if lost {
			if _, err := tx.ExecContext(ctx, `UPDATE volumes SET state = 'lost', error = ?, updated_at = ? WHERE id = ?`,
				ErrorVolumeLost, s.clock.Now().UTC(), vol.ID); err != nil {
				return err
			}
		} else if _, err := tx.ExecContext(ctx, `DELETE FROM volumes WHERE id = ?`, vol.ID); err != nil {
			return err
		}
		return record(s.volumeEntry(vol, "volume.restore_fail", "restore failed: "+msg))
	})
}

// volumeEntry is a feed line about the volume, for its owner.
func (s *Service) volumeEntry(vol Volume, action, summary string) activity.Entry {
	t := volumeTarget(vol)
	return activity.Entry{Kind: activity.KindLifecycle, Action: action, OwnerID: vol.OwnerID, TargetType: t.Type, TargetID: t.ID,
		TargetName: t.Name, Summary: summary}
}

// sweepVolumeRestores ends the volume restores whose job is no longer
// pending or running, as one the queue failed without running its
// handler: the volume is dropped, or kept lost when the provider was
// asked to make it, as a restore that gave up is. It returns how many it
// ended.
func (s *Service) sweepVolumeRestores(ctx context.Context) (int, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT v.id FROM volumes v
		WHERE v.state = 'creating' AND EXISTS (SELECT 1 FROM jobs j WHERE j.kind = ? AND json_extract(j.payload, '$.volume_id') = v.id)
		AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.kind = ? AND j.state IN ('pending', 'running')
			AND json_extract(j.payload, '$.volume_id') = v.id) ORDER BY v.id`, KindVolumeRestore, KindVolumeRestore)
	if err != nil {
		return 0, err
	}
	var found []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return 0, err
		}
		found = append(found, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, err
	}
	n := 0
	for _, id := range found {
		vol, err := s.GetVolume(ctx, id)
		if err != nil {
			return n, err
		}
		if err := s.restoreFailed(audit.WithActor(ctx, audit.System), vol, "its job stopped before it finished"); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
