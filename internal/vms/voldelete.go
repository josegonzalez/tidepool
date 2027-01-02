package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/quotas"
)

// Deleting volumes and their expiry (§7.29). A volume that isn't
// attached is deleted by its owner or an admin (DeleteVolume), home
// volumes too, and lost ones, which deletes whatever the provider may
// have made; an unattached data volume also expires, data.expiry after
// it was detached (the template of the server it was detached from, or
// the global default for one no server held), with warnings to its owner
// 7 days and 1 day before. A deletion marks the volume deleting, which
// frees its home or server name for a new one, and a job deletes it at
// the provider (volume-delete) and then its row, retrying until it
// succeeds (§7.34.2). Its snapshots are kept. A snapshot_copy home is
// deleted when its server is terminated. Offboarding (§7.26.2) builds on
// DeleteVolume.

// KindVolumeDelete deletes a volume at the provider, retrying until it
// succeeds.
const KindVolumeDelete = "volume.delete"

// ExpiryWarnings are how long before a data volume expires its owner is
// warned, longest first.
var ExpiryWarnings = []time.Duration{7 * 24 * time.Hour, 24 * time.Hour}

// ExpiryInterval is how often RunExpiry checks for expiring volumes.
const ExpiryInterval = 15 * time.Minute

// Reasons a volume is deleted.
const (
	ReasonDeleteUser   = "user"
	ReasonDeleteExpiry = "expiry"
	ReasonDeleteCopy   = "copy"
)

// DeleteVolume deletes the volume, which must not be attached, for the
// actor in ctx: its owner or an admin (the caller checks who may). It
// answers the volume as deleting; a job deletes it at the provider and
// then its row. Audited as volume.delete.
func (s *Service) DeleteVolume(ctx context.Context, id string) (Volume, error) {
	return s.deleteVolume(ctx, id, ReasonDeleteUser, func(tx *sql.Tx, vol Volume) error {
		return reachableTx(ctx, tx, "volume", vol.ProviderID)
	})
}

// deleteVolume deletes the volume with reason; check runs on it in the
// transaction first.
func (s *Service) deleteVolume(ctx context.Context, id, reason string, check func(tx *sql.Tx, vol Volume) error) (Volume, error) {
	err := s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		vol, err := getVolume(ctx, tx, id)
		if err != nil {
			return err
		}
		switch {
		case vol.AttachedVMID != "":
			return &VolumeStateError{Problem: "the volume is attached to " + vol.AttachedVMName + "; detach it or terminate the server first"}
		case busy(vol.State):
			return &VolumeStateError{Problem: "the volume is " + vol.State + "; try again once it is done"}
		case vol.State == VolumeCreating:
			return &VolumeStateError{Problem: "the volume is being made; try again once it is done"}
		}
		if err := check(tx, vol); err != nil {
			return err
		}
		var taking int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM snapshots WHERE volume_id = ? AND state = 'creating'`, id).
			Scan(&taking); err != nil {
			return err
		}
		if taking > 0 {
			return &VolumeStateError{Problem: "a snapshot of the volume is being taken; try again once it is done"}
		}
		if err := s.markDeletingTx(ctx, tx, vol, reason); err != nil {
			return err
		}
		if reason == ReasonDeleteExpiry {
			return record(s.volumeEntry(vol, "volume.expire", "deleted after "+expiryText(vol)+" unattached"))
		}
		return nil
	})
	if err != nil {
		return Volume{}, err
	}
	return s.GetVolume(ctx, id)
}

// expiryText says how long the volume was unattached before it expired.
func expiryText(vol Volume) string {
	if vol.LastDetachedAt.IsZero() || vol.DeleteAfter.IsZero() {
		return "its expiry"
	}
	return config.FormatDuration(vol.DeleteAfter.Sub(vol.LastDetachedAt).Round(time.Hour))
}

// markDeletingTx marks the volume deleting, closing its cost period,
// audited as volume.delete with reason, and enqueues the job that
// deletes it, which retries until it succeeds.
func (s *Service) markDeletingTx(ctx context.Context, tx *sql.Tx, vol Volume, reason string) error {
	now := s.clock.Now().UTC()
	if err := s.closeVolumePeriodTx(ctx, tx, vol.ID, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE volumes SET state = 'deleting', attached_vm_id = NULL, accrued_at = NULL, `+noExpiry+`,
		updated_at = ? WHERE id = ?`, now, vol.ID); err != nil {
		return err
	}
	if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "volume.delete", Target: volumeTarget(vol),
		Details: map[string]any{"reason": reason, "kind": vol.Kind, "size": config.FormatSize(vol.SizeBytes), "state": vol.State}}); err != nil {
		return err
	}
	_, _, err := s.queue.EnqueueTx(ctx, tx, KindVolumeDelete, volumePayload{VolumeID: vol.ID}, jobs.RetryForever())
	return err
}

// dropCopyTx deletes the snapshot_copy home of a server that is terminated
// or goes on without volumes: one never asked for is dropped, and any
// other deleted at the provider.
func (s *Service) dropCopyTx(ctx context.Context, tx *sql.Tx, v VM, vol Volume) error {
	var called sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT create_called_at FROM volumes WHERE id = ?`, vol.ID).Scan(&called); err != nil {
		return err
	}
	if vol.ProviderVolumeID == "" && !called.Valid {
		_, err := tx.ExecContext(ctx, `DELETE FROM volumes WHERE id = ?`, vol.ID)
		return err
	}
	if err := s.markDeletingTx(audit.WithActor(ctx, audit.System), tx, vol, ReasonDeleteCopy); err != nil {
		return err
	}
	return s.eventTx(ctx, tx, v.ID, "volumes", "the copy of your home is deleted")
}

// runVolumeDelete has the provider delete the volume, then removes its
// row. A volume the provider never reported making (lost) is deleted by
// its labels and state. A provider that can't delete volumes leaves it,
// with an error, and no expiry.
func (s *Service) runVolumeDelete(ctx context.Context, job jobs.Job) error {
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
	if vol.State != VolumeDeleting {
		return nil
	}
	_, err = s.callFor(ctx, vol.ProviderID, vol.Region, volumeResource(vol.ID), providers.Request{Mode: providers.ModeVolumeDelete,
		Labels: map[string]string{LabelInstallation: s.installation, LabelVolume: vol.ID},
		Volume: &providers.Volume{ID: vol.ProviderVolumeID, Kind: vol.Kind, SizeBytes: vol.SizeBytes}}, nil)
	wctx := context.WithoutCancel(ctx)
	if errors.Is(err, providers.ErrUnsupported) {
		// Back to available, unless it was never made, or a new volume
		// has taken its home or server name meanwhile: then it is lost,
		// for an admin to delete at the provider.
		_, err := s.st.DB().ExecContext(wctx, `UPDATE volumes SET state = CASE WHEN provider_volume_id IS NULL OR EXISTS (
			SELECT 1 FROM volumes o WHERE o.id != volumes.id AND o.kind = volumes.kind AND o.owner_id = volumes.owner_id
			AND o.provider_id = volumes.provider_id AND o.region = volumes.region AND coalesce(o.vm_name, '') = coalesce(volumes.vm_name, '')
			AND `+liveVolume+`) THEN 'lost' ELSE 'available' END, error = ?, `+noExpiry+`, updated_at = ? WHERE id = ?`,
			ErrorDeleteUnsupported, s.clock.Now().UTC(), vol.ID)
		return err
	}
	if err != nil {
		return err
	}
	_, err = s.st.DB().ExecContext(wctx, `DELETE FROM volumes WHERE id = ?`, vol.ID)
	return err
}

// ErrorDeleteUnsupported is the error of a volume whose provider can't
// delete it. Such a volume counts toward storage, lost or not, unless the
// provider never said that it made it, and has no expiry until a server
// takes it.
const ErrorDeleteUnsupported = quotas.ErrorUndeletable

// dataExpiry is how long a data volume detached from the server v is
// kept: its template's data.expiry, or the global one when the template
// can't be read.
func (s *Service) dataExpiry(ctx context.Context, v VM) time.Duration {
	if set, err := s.settings(ctx, versions{}, v); err == nil {
		return set.Data.Expiry.Std()
	}
	return s.cfg().Defaults.Data.Expiry.Std()
}

// expiring is an unattached data volume's expiry, as CheckExpiry reads
// it.
type expiring struct {
	vol      Volume
	warned   sql.NullInt64
	warnedAt sql.NullTime
}

// CheckExpiry warns the owners of unattached data volumes that expire
// within a warning's lead, and deletes the ones whose expiry has come,
// each once its last warning (1 day) has had its full lead: a volume
// whose 1-day warning wasn't sent in time, as after the control server
// was down, is warned now and its expiry put back a day. An unattached
// data volume without an expiry (one from before expiry, or whose attach
// failed) is given the global data.expiry from when it was detached. It
// returns how many it deleted.
func (s *Service) CheckExpiry(ctx context.Context) (int, error) {
	ctx = audit.WithActor(ctx, audit.System)
	now := s.clock.Now().UTC()
	if err := s.setMissingExpiries(ctx); err != nil {
		return 0, fmt.Errorf("vms: setting volume expiries: %w", err)
	}
	soon := now.Add(ExpiryWarnings[0])
	list, err := s.expiring(ctx, soon)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range list {
		deleted, err := s.expire(ctx, e, now)
		if err != nil {
			return n, err
		}
		if deleted {
			n++
		}
	}
	return n, nil
}

// setMissingExpiries gives each unattached data volume without an
// expiry the global data.expiry from when it was detached, or last
// changed, but at least the longest warning's lead from now, so its
// owner gets every warning. One its provider can't delete gets none.
func (s *Service) setMissingExpiries(ctx context.Context) error {
	vols, err := queryVolumes(ctx, s.st.ReadDB(), `o.kind = 'data' AND o.scratch = 0 AND o.attached_vm_id IS NULL
		AND o.delete_after IS NULL AND o.state IN ('available', 'lost') AND coalesce(o.error, '') != ?`, ErrorDeleteUnsupported)
	if err != nil {
		return err
	}
	expiry := s.cfg().Defaults.Data.Expiry.Std()
	for _, v := range vols {
		from := v.LastDetachedAt
		if from.IsZero() {
			from = v.UpdatedAt
		}
		at := maxTime(from.UTC().Add(expiry), s.clock.Now().UTC().Add(ExpiryWarnings[0]))
		if _, err := s.st.DB().ExecContext(ctx, `UPDATE volumes SET delete_after = ? WHERE id = ? AND delete_after IS NULL
			AND attached_vm_id IS NULL`, at, v.ID); err != nil {
			return err
		}
	}
	return nil
}

// expiring returns the unattached data volumes that expire by soon,
// leaving out those their provider can't delete.
func (s *Service) expiring(ctx context.Context, soon time.Time) ([]expiring, error) {
	vols, err := queryVolumes(ctx, s.st.ReadDB(), `o.kind = 'data' AND o.scratch = 0 AND o.attached_vm_id IS NULL
		AND o.state IN ('available', 'lost') AND o.delete_after IS NOT NULL AND o.delete_after <= ?
		AND coalesce(o.error, '') != ?`, soon, ErrorDeleteUnsupported)
	if err != nil {
		return nil, err
	}
	out := make([]expiring, 0, len(vols))
	for _, v := range vols {
		e := expiring{vol: v}
		if err := s.st.ReadDB().QueryRowContext(ctx, `SELECT expiry_warned, expiry_warned_at FROM volumes WHERE id = ?`, v.ID).
			Scan(&e.warned, &e.warnedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// expire warns of or deletes one expiring volume, reporting whether it
// deleted it.
func (s *Service) expire(ctx context.Context, e expiring, now time.Time) (bool, error) {
	last := ExpiryWarnings[len(ExpiryWarnings)-1]
	left := e.vol.DeleteAfter.Sub(now)
	if left <= 0 {
		if e.warned.Valid && time.Duration(e.warned.Int64)*time.Second == last && now.Sub(e.warnedAt.Time) >= last {
			_, err := s.deleteVolume(ctx, e.vol.ID, ReasonDeleteExpiry, func(_ *sql.Tx, cur Volume) error {
				// Only as long as nothing changed since it was read.
				if !cur.DeleteAfter.Equal(e.vol.DeleteAfter) {
					return errExpiryMoved
				}
				return nil
			})
			if errors.Is(err, errExpiryMoved) || errors.Is(err, ErrVolumeNotFound) || errors.Is(err, ErrVolumeState) {
				return false, nil
			}
			return err == nil, err
		}
		// The last warning hasn't had its lead: send it now, and put
		// the expiry back by it.
		return false, s.warnExpiry(ctx, e, last, now.Add(last))
	}
	// The shortest lead the time left is within.
	lead := ExpiryWarnings[0]
	for _, l := range ExpiryWarnings {
		if left <= l {
			lead = l
		}
	}
	if e.warned.Valid && time.Duration(e.warned.Int64)*time.Second <= lead {
		return false, nil
	}
	at := e.vol.DeleteAfter
	if lead == last {
		// The last warning gets its full lead.
		at = maxTime(at, now.Add(last))
	}
	return false, s.warnExpiry(ctx, e, lead, at)
}

// maxTime is the later of a and b.
func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

var errExpiryMoved = errors.New("vms: the volume's expiry moved")

// warnExpiry records that the expiry warning of lead was sent for the
// volume, which now expires at at, audited as volume.expiry_warn by the
// system, and posts it to its owner's feed.
func (s *Service) warnExpiry(ctx context.Context, e expiring, lead time.Duration, at time.Time) error {
	ctx = context.WithoutCancel(ctx)
	now := s.clock.Now().UTC()
	return s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		res, err := tx.ExecContext(ctx, `UPDATE volumes SET expiry_warned = ?, expiry_warned_at = ?, delete_after = ?
			WHERE id = ? AND attached_vm_id IS NULL AND delete_after = ? AND state IN ('available', 'lost')`,
			int64(lead/time.Second), now, at, e.vol.ID, e.vol.DeleteAfter)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			// Attached, deleted or moved since it was read.
			return nil
		}
		in := Humanize(at.Sub(now))
		if d := at.Sub(now); d >= 24*time.Hour {
			in = plural(int((d+time.Hour)/(24*time.Hour)), "day")
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "volume.expiry_warn", Target: volumeTarget(e.vol),
			Details: map[string]any{"delete_after": at, "lead": config.FormatDuration(lead)}}); err != nil {
			return err
		}
		return record(s.volumeEntry(e.vol, "volume.expiry_warning", "is deleted in "+in+
			" for being unattached; attach it to a server, or create a server named "+e.vol.VMName+" in "+e.vol.Region+", to keep it"))
	})
}

// RunExpiry checks volume expiries (CheckExpiry) at once and every
// ExpiryInterval, until ctx ends.
func (s *Service) RunExpiry(ctx context.Context) {
	for {
		if _, err := s.CheckExpiry(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("vms: checking volume expiries", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-s.clock.After(ExpiryInterval):
		}
	}
}
