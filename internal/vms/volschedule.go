package vms

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/quotas"
)

// Scheduled snapshots (§7.29). A template's snapshots.schedule, a cron
// expression in UTC, takes a snapshot of each home and data volume
// attached to its servers that aren't terminated or failed, as of the
// template version each server was created with. Each volume keeps when
// the schedule last took (or first saw) it, last_scheduled_at, so a run
// missed while the control server was down is taken once when it is
// back, and a volume newly attached waits for the schedule's next time.
// A scheduled snapshot that succeeds deletes the volume's oldest
// scheduled ones past snapshots.keep; on-demand snapshots are kept until
// deleted. A snapshot the storage quota refuses is skipped, with a line
// in the owner's feed.

// ScheduleInterval is how often RunSnapshots checks the schedules.
const ScheduleInterval = time.Minute

// scheduled is a volume a schedule may snapshot, and its server.
type scheduled struct {
	vol  Volume
	vm   VM
	last sql.NullTime
}

// CheckSchedules takes the snapshots the schedules have due, returning
// how many it took.
func (s *Service) CheckSchedules(ctx context.Context) (int, error) {
	ctx = audit.WithActor(ctx, audit.System)
	list, err := s.scheduledVolumes(ctx)
	if err != nil {
		return 0, err
	}
	now := s.clock.Now().UTC()
	cache := versions{}
	n := 0
	for _, sv := range list {
		set, err := s.settings(ctx, cache, sv.vm)
		if err != nil {
			continue
		}
		sc, err := config.CompileSchedule(set.Snapshots.Schedule)
		if err != nil || !sc.On() {
			continue
		}
		if !sv.last.Valid {
			// First seen: the schedule's next time is the first.
			if err := s.markScheduled(ctx, sv.vol.ID, now); err != nil {
				return n, err
			}
			continue
		}
		if next, ok := sc.Next(sv.last.Time); !ok || next.After(now) {
			continue
		}
		took, err := s.takeScheduled(ctx, sv, set.Snapshots.Keep, now)
		if err != nil {
			return n, err
		}
		if took {
			n++
		}
	}
	homes, err := s.checkHomeSchedules(ctx, cache, now)
	return n + homes, err
}

// scheduledVolumes returns the volumes attached to servers that aren't
// terminated or failed, which a schedule may snapshot.
func (s *Service) scheduledVolumes(ctx context.Context) ([]scheduled, error) {
	vols, err := queryVolumes(ctx, s.st.ReadDB(), `o.attached_vm_id IS NOT NULL AND o.scratch = 0 AND o.provider_volume_id IS NOT NULL
		AND a.state NOT IN ('terminating', 'terminated', 'failed')`)
	if err != nil {
		return nil, err
	}
	out := make([]scheduled, 0, len(vols))
	for _, v := range vols {
		sv := scheduled{vol: v}
		if sv.vm, err = s.Get(ctx, v.AttachedVMID); err != nil {
			return nil, err
		}
		if err := s.st.ReadDB().QueryRowContext(ctx, `SELECT last_scheduled_at FROM volumes WHERE id = ?`, v.ID).
			Scan(&sv.last); err != nil {
			return nil, err
		}
		out = append(out, sv)
	}
	return out, nil
}

// markScheduled records that the schedule last took (or saw) the volume
// at.
func (s *Service) markScheduled(ctx context.Context, id string, at time.Time) error {
	_, err := s.st.DB().ExecContext(context.WithoutCancel(ctx), `UPDATE volumes SET last_scheduled_at = ? WHERE id = ?`, at, id)
	return err
}

// takeScheduled takes the volume's scheduled snapshot, keeping keep of
// them, and records the run whether it was taken or skipped: a volume
// being changed, or one whose snapshot is still being taken, is skipped
// silently, and one the storage quota refuses with a line in its
// owner's feed.
func (s *Service) takeScheduled(ctx context.Context, sv scheduled, keep int, now time.Time) (bool, error) {
	var stateErr *VolumeStateError
	var exceeded *quotas.ExceededError
	took := false
	err := s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		vol, err := getVolume(ctx, tx, sv.vol.ID)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE volumes SET last_scheduled_at = ? WHERE id = ?`, now, vol.ID); err != nil {
			return err
		}
		_, err = s.takeSnapshotTx(ctx, tx, vol, keep)
		switch {
		case errors.As(err, &exceeded):
			return record(s.volumeEntry(vol, "snapshot.skip", "scheduled snapshot skipped: "+exceeded.Message()))
		case errors.As(err, &stateErr):
			return nil
		case err != nil:
			return err
		}
		took = true
		return nil
	})
	if errors.Is(err, ErrVolumeNotFound) {
		return false, nil
	}
	return took, err
}

// RunSnapshots checks the snapshot schedules (CheckSchedules) at once
// and every ScheduleInterval, until ctx ends.
func (s *Service) RunSnapshots(ctx context.Context) {
	for {
		if _, err := s.CheckSchedules(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("vms: taking scheduled snapshots", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-s.clock.After(ScheduleInterval):
		}
	}
}
