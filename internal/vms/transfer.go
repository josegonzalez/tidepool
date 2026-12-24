package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/objstore"
	"github.com/josegonzalez/tidepool/internal/quotas"
)

// Volume transfer (§7.26.2). An admin gives a disabled user's home and
// data volumes, their volume snapshots and their sync home (its objects
// and its snapshots) to another, enabled user, before the disabled
// user's data is deleted or while it is held; what moved is no longer
// deleted with the rest. Nothing is merged: a transfer is refused when
// the target already has a home in the same provider and region, a data
// volume of the same server name there, or a sync home. It is refused
// while a volume is attached or changing, a snapshot is being taken or
// deleted, or a server holds the sync home's write lease: terminate the
// servers first. The target's storage quota is checked, unless the admin
// overrides it, which is audited.
//
// Block volumes and snapshots move in the request's transaction: their
// rows change owner (provider ids and labels don't name owners), and a
// volume's open cost period is closed for the old owner and opened for
// the new one. A sync home moves in a job (KindHomeTransfer), since its
// objects are copied: a home_transfers row records it, its objects are
// copied server-side to the target's prefixes (copy), its rows are
// re-keyed to the target in the transaction that moves it to the next
// stage, and the source's objects are deleted (delete). While it runs, neither user's home can be snapshotted,
// restored or leased, and the target's sync home servers can't be
// created or started.

// KindHomeTransfer moves a sync home from one user to another.
const KindHomeTransfer = "home.transfer"

// Home transfer stages.
const (
	transferCopy   = "copy"
	transferDelete = "delete"
)

// TransferError is a transfer refused for what the users have, with a
// code for the API.
type TransferError struct {
	Code, Problem string
}

func (e *TransferError) Error() string { return "vms: " + e.Problem }

// Transfer codes.
const (
	TransferHomeExists   = "home_exists"
	TransferNameTaken    = "volume_name_taken"
	TransferBusy         = "transfer_busy"
	TransferNothing      = "nothing_to_transfer"
	TransferNotDisabled  = "user_not_disabled"
	TransferTarget       = "bad_target"
	TransferPastDate     = "past_date"
	TransferHomeDeleting = "home_deleting"
)

// TransferResult is what a transfer moved.
type TransferResult struct {
	Volumes, Snapshots int
	// SyncHome is true when the sync home is moving, in a job.
	SyncHome bool
	// StorageBytes is what the target's storage quota counted.
	StorageBytes int64
	// QuotaOverride is the quota the admin's override went past, or "".
	QuotaOverride string
}

// homeTransferPayload is the home transfer job's payload.
type homeTransferPayload struct {
	From string `json:"from"`
}

// TransferUserData gives the disabled user from's volumes, volume
// snapshots and sync home to the enabled user to, for the admin in ctx.
// override skips the target's storage quota. Each volume, snapshot and
// the sync home is audited as volume.transfer, naming both users.
func (s *Service) TransferUserData(ctx context.Context, from, to string, override bool) (TransferResult, error) {
	var out TransferResult
	err := s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		out = TransferResult{}
		fromName, toName, err := s.transferUsersTx(ctx, tx, from, to)
		if err != nil {
			return err
		}
		vols, err := s.transferVolumesTx(ctx, tx, from, to)
		if err != nil {
			return err
		}
		snaps, err := s.transferSnapshotsTx(ctx, tx, from)
		if err != nil {
			return err
		}
		home, err := s.transferHomeCheckTx(ctx, tx, from, to)
		if err != nil {
			return err
		}
		if len(vols)+len(snaps) == 0 && !home {
			return &TransferError{Code: TransferNothing, Problem: "the user has no volumes, snapshots or sync home to transfer"}
		}
		if s.quotas != nil {
			u, err := s.quotas.Usage(ctx, tx, from, "")
			if err != nil {
				return err
			}
			out.StorageBytes = u.StorageBytes
			if err := s.quotas.CheckStorageTx(ctx, tx, to, u.StorageBytes); err != nil {
				qe, ok := errors.AsType[*quotas.ExceededError](err)
				if !ok || !override {
					return err
				}
				out.QuotaOverride = qe.Message()
			}
		}
		details := func() map[string]any {
			d := map[string]any{"from_user_id": from, "from_user": fromName, "to_user_id": to, "to_user": toName}
			if out.QuotaOverride != "" {
				d["quota_override"] = out.QuotaOverride
			}
			return d
		}
		now := s.clock.Now().UTC()
		for _, vol := range vols {
			if err := s.closeVolumePeriodTx(ctx, tx, vol.ID, now); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE volumes SET owner_id = ?, accrued_at = CASE WHEN accrued_at IS NULL THEN NULL ELSE ? END,
				`+noExpiry+`, updated_at = ? WHERE id = ?`, to, now, now, vol.ID); err != nil {
				return err
			}
			d := details()
			d["kind"], d["size"] = vol.Kind, config.FormatSize(vol.SizeBytes)
			if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "volume.transfer", Target: volumeTarget(vol), Details: d}); err != nil {
				return err
			}
		}
		for _, n := range snaps {
			if _, err := tx.ExecContext(ctx, `UPDATE snapshots SET owner_id = ?, updated_at = ? WHERE id = ?`, to, now, n.ID); err != nil {
				return err
			}
			if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "volume.transfer", Target: snapshotTarget(n), Details: details()}); err != nil {
				return err
			}
		}
		if home {
			if _, err := tx.ExecContext(ctx, `INSERT INTO home_transfers (from_user, to_user, stage, started_by, started_at)
				VALUES (?, ?, ?, ?, ?)`, from, to, transferCopy, nullString(audit.ActorFrom(ctx).ID), now); err != nil {
				return err
			}
			if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "volume.transfer", Target: homeTarget(from, fromName),
				Details: details()}); err != nil {
				return err
			}
			if _, _, err := s.queue.EnqueueTx(ctx, tx, KindHomeTransfer, homeTransferPayload{From: from}, jobs.RetryForever()); err != nil {
				return err
			}
		}
		out.Volumes, out.Snapshots, out.SyncHome = len(vols), len(snaps), home
		return record(activity.Entry{Kind: activity.KindLifecycle, Action: "volume.transfer", OwnerID: to, TargetType: "user",
			TargetID: to, TargetName: toName, Summary: "received " + transferSummary(out) + " from " + fromName})
	})
	return out, err
}

// transferSummary says what a transfer moved.
func transferSummary(r TransferResult) string {
	var parts []string
	if r.Volumes > 0 {
		parts = append(parts, plural(r.Volumes, "volume"))
	}
	if r.Snapshots > 0 {
		parts = append(parts, plural(r.Snapshots, "snapshot"))
	}
	if r.SyncHome {
		parts = append(parts, "the sync home and its snapshots")
	}
	return joinNames(parts)
}

// transferUsersTx checks the transfer's users: from disabled and its
// data not yet deleted, to another, enabled user. It returns their
// usernames.
func (s *Service) transferUsersTx(ctx context.Context, tx *sql.Tx, from, to string) (string, string, error) {
	if from == to {
		return "", "", &TransferError{Code: TransferTarget, Problem: "a user's volumes can't be transferred to themselves"}
	}
	var fromName, toName string
	var fromDisabled, fromDone, fromDate, toDisabled sql.NullTime
	var fromHeld bool
	err := tx.QueryRowContext(ctx, `SELECT username, disabled_at, offboarded_at, volumes_delete_after, offboard_hold_reason IS NOT NULL
		FROM users WHERE id = ?`, from).Scan(&fromName, &fromDisabled, &fromDone, &fromDate, &fromHeld)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", err
	}
	switch {
	case !fromDisabled.Valid:
		return "", "", &TransferError{Code: TransferNotDisabled, Problem: "only a disabled user's volumes can be transferred; disable " + fromName + " first"}
	case fromDone.Valid:
		return "", "", &TransferError{Code: TransferNothing, Problem: fromName + "'s data was already deleted"}
	case !fromHeld && fromDate.Valid && !fromDate.Time.After(s.clock.Now()):
		// Past the date the sweep may be deleting; a hold stops it.
		return "", "", &TransferError{Code: TransferPastDate, Problem: fromName + "'s deletion date has passed; hold their data first"}
	}
	err = tx.QueryRowContext(ctx, `SELECT username, disabled_at FROM users WHERE id = ?`, to).Scan(&toName, &toDisabled)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", &TransferError{Code: TransferTarget, Problem: "there is no such user to transfer to"}
	}
	if err != nil {
		return "", "", err
	}
	if toDisabled.Valid {
		return "", "", &TransferError{Code: TransferTarget, Problem: toName + " is disabled; transfer to an enabled user"}
	}
	return fromName, toName, nil
}

// transferVolumesTx returns from's volumes to move, all of them but
// those being deleted, refusing when one is attached, changing or being
// made, or when to has a home or data volume one would collide with.
func (s *Service) transferVolumesTx(ctx context.Context, tx *sql.Tx, from, to string) ([]Volume, error) {
	vols, err := queryVolumes(ctx, tx, `o.owner_id = ? AND o.state != 'deleting'`, from)
	if err != nil {
		return nil, err
	}
	for _, vol := range vols {
		switch {
		case vol.AttachedVMID != "":
			return nil, &TransferError{Code: TransferBusy, Problem: "the " + volumeTarget(vol).Name + " is attached to " + vol.AttachedVMName +
				"; terminate the server first"}
		case busy(vol.State) || vol.State == VolumeCreating:
			return nil, &TransferError{Code: TransferBusy, Problem: "the " + volumeTarget(vol).Name + " is " + vol.State +
				"; try again once it is done"}
		case vol.State == VolumeLost:
			// Lost volumes collide with nothing.
			continue
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM volumes o WHERE o.owner_id = ? AND o.kind = ? AND o.provider_id = ?
			AND o.region = ? AND coalesce(o.vm_name, '') = ? AND `+liveVolume, to, vol.Kind, vol.ProviderID, vol.Region, vol.VMName).
			Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			continue
		}
		if vol.Kind == VolumeHome {
			return nil, &TransferError{Code: TransferHomeExists, Problem: "the target already has a home in " + vol.Region + "; volumes are never merged"}
		}
		return nil, &TransferError{Code: TransferNameTaken, Problem: "the target already has a data volume of " + vol.VMName + " in " + vol.Region +
			"; volumes are never merged"}
	}
	return vols, nil
}

// transferSnapshotsTx returns from's volume snapshots to move, refusing
// while one is being taken or deleted. Snapshots a template seeds from
// stay with from, and offboarding keeps them.
func (s *Service) transferSnapshotsTx(ctx context.Context, tx *sql.Tx, from string) ([]Snapshot, error) {
	seeds, err := s.seedSnapshots(ctx)
	if err != nil {
		return nil, err
	}
	snaps, err := querySnapshots(ctx, tx, `n.owner_id = ? AND n.source = ?`, from, SnapshotVolume)
	if err != nil {
		return nil, err
	}
	var out []Snapshot
	for _, n := range snaps {
		if len(seeds[n.ID]) > 0 {
			continue
		}
		if n.State == SnapshotCreating || n.State == SnapshotDeleting {
			return nil, &TransferError{Code: TransferBusy, Problem: "the snapshot " + n.ID + " is " + n.State + "; try again once it is done"}
		}
		out = append(out, n)
	}
	return out, nil
}

// transferHomeCheckTx reports whether from has a sync home to move to
// to, refusing when either is in use or to has one.
func (s *Service) transferHomeCheckTx(ctx context.Context, tx *sql.Tx, from, to string) (bool, error) {
	var moving int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM home_transfers WHERE from_user IN (?, ?) OR to_user IN (?, ?)`,
		from, to, from, to).Scan(&moving); err != nil {
		return false, err
	}
	if moving > 0 {
		return false, &TransferError{Code: TransferBusy, Problem: "a sync home transfer of one of the users is still running; try again once it is done"}
	}
	for _, u := range []string{from, to} {
		deleting, err := syncHomeDeletingTx(ctx, tx, u)
		if err != nil {
			return false, err
		}
		if deleting {
			return false, &TransferError{Code: TransferHomeDeleting, Problem: "a sync home of one of the users is being deleted by offboarding; it can't be transferred"}
		}
	}
	has, err := s.hasSyncDataTx(ctx, tx, from)
	if err != nil || !has {
		return false, err
	}
	for _, u := range []string{from, to} {
		if err := s.homeIdleTx(ctx, tx, u); err != nil {
			return false, err
		}
	}
	targetHas, err := s.hasSyncDataTx(ctx, tx, to)
	if err != nil {
		return false, err
	}
	if targetHas {
		return false, &TransferError{Code: TransferHomeExists, Problem: "the target already has a sync home; homes are never merged"}
	}
	if _, err := s.objClient(); err != nil {
		return false, err
	}
	return true, nil
}

// hasSyncDataTx reports whether the user has a sync home: a push stored
// something, a sync snapshot is recorded, or a live server holds its
// lease.
func (s *Service) hasSyncDataTx(ctx context.Context, tx *sql.Tx, userID string) (bool, error) {
	pushed, err := homeHasPushTx(ctx, tx, userID)
	if err != nil || pushed {
		return pushed, err
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM snapshots WHERE owner_id = ? AND source = 'sync') +
		(SELECT count(*) FROM sync_homes h JOIN vms v ON v.id = h.lease_vm_id WHERE h.user_id = ? AND v.state != 'terminated')`,
		userID, userID).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// homeIdleTx refuses while a live server holds the user's sync home's
// lease, the home is being restored, a sync snapshot of it is being
// taken or deleted, or a URL presigned for it hasn't expired.
func (s *Service) homeIdleTx(ctx context.Context, tx *sql.Tx, userID string) error {
	var holder, restoring sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT h.lease_vm_id, h.restoring_snapshot_id FROM sync_homes h
		LEFT JOIN vms v ON v.id = h.lease_vm_id WHERE h.user_id = ? AND (v.id IS NULL OR v.state != 'terminated')`, userID).
		Scan(&holder, &restoring)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if holder.Valid {
		var name string
		_ = tx.QueryRowContext(ctx, `SELECT name FROM vms WHERE id = ?`, holder.String).Scan(&name)
		return &TransferError{Code: TransferBusy, Problem: "the server " + name + " holds a sync home's write lease; terminate it first"}
	}
	if restoring.Valid {
		return &TransferError{Code: TransferBusy, Problem: "a sync home is being restored from a snapshot; try again once it is done"}
	}
	var busySnaps, live int
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM snapshots WHERE owner_id = ? AND source = 'sync'
		AND state IN ('creating', 'deleting')), (SELECT count(*) FROM sync_presigns WHERE user_id = ? AND expires_at > ?)`,
		userID, userID, s.clock.Now().UTC()).Scan(&busySnaps, &live); err != nil {
		return err
	}
	if busySnaps > 0 {
		return &TransferError{Code: TransferBusy, Problem: "a sync home snapshot is being taken or deleted; try again once it is done"}
	}
	if live > 0 {
		return &TransferError{Code: TransferBusy, Problem: "a server was given URLs to the sync home in the last few minutes; try again shortly"}
	}
	return nil
}

// homeMovingTx refuses while a sync home transfer from or to the user
// runs, or while offboarding deletes the user's sync home.
func homeMovingTx(ctx context.Context, q rowQuerier, userID string) error {
	var n int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM home_transfers WHERE from_user = ? OR to_user = ?`, userID, userID).
		Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return &VolumeStateError{Problem: "the sync home is being transferred between users; try again once it is done"}
	}
	deleting, err := syncHomeDeletingTx(ctx, q, userID)
	if err != nil {
		return err
	}
	if deleting {
		return &VolumeStateError{Problem: "the sync home is being deleted"}
	}
	return nil
}

// runHomeTransfer moves a sync home: it copies the source's objects to
// the target's prefixes, re-keys the rows to the target, then deletes
// the source's objects. Each stage is recorded, so a job that stops
// resumes at its stage, and copies skip what is already there.
func (s *Service) runHomeTransfer(ctx context.Context, job jobs.Job) error {
	ctx = audit.WithActor(ctx, audit.System)
	var p homeTransferPayload
	if err := job.Decode(&p); err != nil {
		return jobs.Permanent(err)
	}
	var to, stage string
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT to_user, stage FROM home_transfers WHERE from_user = ?`, p.From).Scan(&to, &stage)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	c, err := s.objClient()
	if err != nil {
		return err
	}
	unlockFrom, err := s.lockPool(ctx, p.From)
	if err != nil {
		return err
	}
	defer unlockFrom()
	unlockTo, err := s.lockPool(ctx, to)
	if err != nil {
		return err
	}
	defer unlockTo()
	pairs := [][2]string{{s.syncPrefix(p.From), s.syncPrefix(to)}, {s.snapPrefix(p.From), s.snapPrefix(to)}}
	if stage == transferCopy {
		for _, pr := range pairs {
			if err := copyPrefix(ctx, c, pr[0], pr[1]); err != nil {
				return fmt.Errorf("vms: copying %s: %w", pr[0], err)
			}
		}
		if err := s.switchHomeTx(context.WithoutCancel(ctx), p.From, to); err != nil {
			return err
		}
		s.measureHome(ctx, to, true)
		_ = s.measurePool(ctx, to)
	}
	for _, pr := range pairs {
		if err := deletePrefix(ctx, c, pr[0]); err != nil {
			return fmt.Errorf("vms: deleting %s: %w", pr[0], err)
		}
	}
	_, err = s.st.DB().ExecContext(context.WithoutCancel(ctx), `DELETE FROM home_transfers WHERE from_user = ?`, p.From)
	return err
}

// switchHomeTx re-keys the source's sync home rows to the target, in one
// transaction with the move to the delete stage: its sync_homes row,
// without a lease, and its sync snapshots; its presigned keys, all
// expired, go. A target row with nothing pushed is replaced.
func (s *Service) switchHomeTx(ctx context.Context, from, to string) error {
	now := s.clock.Now().UTC()
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`DELETE FROM sync_presigns WHERE user_id IN (?, ?)`, []any{from, to}},
			{`DELETE FROM sync_homes WHERE user_id = ?`, []any{to}},
			{`UPDATE sync_homes SET user_id = ?, lease_vm_id = NULL, lease_since = NULL, lease_ready = 0, unpushed = 0,
				final_since = NULL, pending_bytes = 0, pending_keys = 0, updated_at = ? WHERE user_id = ?`, []any{to, now, from}},
			{`UPDATE snapshots SET owner_id = ?, updated_at = ? WHERE owner_id = ? AND source = 'sync'`, []any{to, now, from}},
			{`UPDATE home_transfers SET stage = ? WHERE from_user = ?`, []any{transferDelete, from}},
		} {
			if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
				return err
			}
		}
		// Home seeding (§7.9.2.1) seeds a sync home only when its
		// restore finds no manifest, and the moved home has one, so it
		// is never seeded over. A moved block home volume keeps its
		// seeded_at the same way, as it keeps its row.
		return nil
	})
}

// copyPrefix copies every object under src to the same key under dst,
// skipping those already there.
func copyPrefix(ctx context.Context, c *objstore.Client, src, dst string) error {
	var keys []string
	if _, _, err := c.UsageEach(ctx, src, 0, func(key string, _ int64) { keys = append(keys, key) }); err != nil {
		return err
	}
	for _, k := range keys {
		to := dst + strings.TrimPrefix(k, src)
		ok, err := c.Exists(ctx, to)
		if err != nil {
			return err
		}
		if ok {
			continue
		}
		if err := c.Copy(ctx, k, to); err != nil {
			return err
		}
	}
	return nil
}

// nullString is s, or NULL when empty.
func nullString(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }
