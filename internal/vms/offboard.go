package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/objstore"
)

// Offboarding (§7.26.2). Disabling a user stops their running servers
// (StopUserServers), and their servers can't be started while they are
// disabled. Once their deletion date comes, DeleteUserData terminates
// their servers, then deletes their volumes, snapshots and sync home,
// one step per call: a call whose steps wait on jobs (a terminate, a
// volume or snapshot delete) reports it isn't done, and the caller
// calls again later.

// ReasonOffboard is the reason of the stops, terminates and deletes
// offboarding makes.
const ReasonOffboard = "offboard"

// ErrOwnerDisabled refuses a start of a disabled user's server.
var ErrOwnerDisabled = errors.New("vms: the server's owner is disabled")

// ownerEnabledTx returns ErrOwnerDisabled when the user is disabled.
func ownerEnabledTx(ctx context.Context, q rowQuerier, userID string) error {
	if userID == "" {
		return nil
	}
	var disabled sql.NullTime
	err := q.QueryRowContext(ctx, `SELECT disabled_at FROM users WHERE id = ?`, userID).Scan(&disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if disabled.Valid {
		return ErrOwnerDisabled
	}
	return nil
}

// StopUserServers stops the user's running and bootstrapping servers
// for the system, with ReasonOffboard, while the user is disabled. It
// returns how many it stopped.
func (s *Service) StopUserServers(ctx context.Context, userID string) (int, error) {
	vs, err := vmsWhere(ctx, s.st.ReadDB(), `owner_id = ? AND state IN ('running', 'bootstrapping')`, userID)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, v := range vs {
		_, _, ran, err := s.actFor(ctx, v.ID, StateStopping, sysAction{reason: ReasonOffboard,
			summary: "stopping: its owner is disabled", dueTx: func(tx *sql.Tx, _ VM) (bool, error) {
				err := ownerEnabledTx(ctx, tx, userID)
				if errors.Is(err, ErrOwnerDisabled) {
					return true, nil
				}
				return false, err
			}})
		if err != nil && !errors.Is(err, ErrNotFound) {
			return n, err
		}
		if ran {
			n++
		}
	}
	return n, nil
}

// ownerDisabled reports whether the user is still disabled.
func (s *Service) ownerDisabled(ctx context.Context, userID string) bool {
	return errors.Is(ownerEnabledTx(ctx, s.st.ReadDB(), userID), ErrOwnerDisabled)
}

// offboardDueTx returns auth.ErrNotDue unless the user's data is due
// for deletion now (auth.OffboardDueTx). Every transaction that deletes
// for offboarding checks it, so a hold, a date moved or an enable that
// lands during a sweep stops what is left of it.
func (s *Service) offboardDueTx(ctx context.Context, q rowQuerier, userID string) error {
	return auth.OffboardDueTx(ctx, q, userID, s.clock.Now())
}

// transferringTx reports whether a sync home transfer from or to the
// user is running.
func transferringTx(ctx context.Context, q rowQuerier, userID string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM home_transfers WHERE from_user = ? OR to_user = ?`, userID, userID).Scan(&n)
	return n > 0, err
}

// OffboardResult is what DeleteUserData did and left.
type OffboardResult struct {
	// Done is true when nothing is left to wait for: whatever remains
	// is listed in Kept.
	Done bool
	// Kept lists what offboarding leaves, for admins: volumes and
	// snapshots the provider can't delete, and snapshots a template
	// seeds data volumes from.
	Kept []string
}

// DeleteUserData deletes a disabled user's servers, volumes, snapshots
// and sync home, for the system, with ReasonOffboard: it terminates the
// servers (dropping a sync home's write lease without a push, since the
// home is deleted next), then, once none is left, deletes the volumes
// and snapshots, then the sync home's objects and rows. Snapshots a
// template's data_seed names, and volumes and snapshots the provider
// can't delete, are kept and listed. Each step enqueues jobs; the call
// reports Done once none is left to wait for.
func (s *Service) DeleteUserData(ctx context.Context, userID string) (OffboardResult, error) {
	ctx = audit.WithActor(ctx, audit.System)
	if !s.ownerDisabled(ctx, userID) {
		return OffboardResult{}, ErrState
	}
	switch err := s.offboardDueTx(ctx, s.st.ReadDB(), userID); {
	case errors.Is(err, auth.ErrNotDue):
		return OffboardResult{}, nil
	case err != nil:
		return OffboardResult{}, err
	}
	// Nothing is deleted while a sync home transfer moves, as what it
	// moves is no longer the user's; what is left is looked at after.
	if moving, err := transferringTx(ctx, s.st.ReadDB(), userID); err != nil || moving {
		return OffboardResult{}, err
	}
	if left, err := s.terminateUserServers(ctx, userID); err != nil || left {
		return OffboardResult{}, err
	}
	var out OffboardResult
	volsLeft, kept, err := s.deleteUserVolumes(ctx, userID)
	if err != nil {
		return OffboardResult{}, err
	}
	out.Kept = append(out.Kept, kept...)
	snapsLeft, kept, err := s.deleteUserSnapshots(ctx, userID)
	if err != nil {
		return OffboardResult{}, err
	}
	out.Kept = append(out.Kept, kept...)
	if volsLeft || snapsLeft {
		return out, nil
	}
	homeLeft, err := s.deleteSyncHome(ctx, userID)
	if err != nil {
		return OffboardResult{}, err
	}
	out.Done = !homeLeft
	return out, nil
}

// terminateUserServers terminates the user's servers that aren't, and
// reports whether any is left that isn't terminated.
func (s *Service) terminateUserServers(ctx context.Context, userID string) (bool, error) {
	vs, err := vmsWhere(ctx, s.st.ReadDB(), `owner_id = ? AND state != 'terminated'`, userID)
	if err != nil {
		return false, err
	}
	for _, v := range vs {
		if v.State == StateTerminating {
			continue
		}
		_, _, _, err := s.actFor(ctx, v.ID, StateTerminating, sysAction{reason: ReasonOffboard, force: true,
			summary: "terminating: its owner was offboarded", dueTx: func(tx *sql.Tx, cur VM) (bool, error) {
				err := s.offboardDueTx(ctx, tx, userID)
				if errors.Is(err, auth.ErrNotDue) {
					return false, nil
				}
				return err == nil && cur.OwnerID == userID, err
			}})
		if err != nil && !errors.Is(err, ErrState) && !errors.Is(err, ErrNotFound) {
			return true, fmt.Errorf("vms: terminating %s: %w", v.ID, err)
		}
	}
	return len(vs) > 0, nil
}

// deleteUserVolumes deletes the user's volumes that can be, and reports
// whether any is left to wait for, and the ones kept because their
// provider can't delete them.
func (s *Service) deleteUserVolumes(ctx context.Context, userID string) (bool, []string, error) {
	vols, err := queryVolumes(ctx, s.st.ReadDB(), `o.owner_id = ?`, userID)
	if err != nil {
		return false, nil, err
	}
	left := false
	var kept []string
	for _, vol := range vols {
		switch {
		case vol.Error == ErrorDeleteUnsupported:
			kept = append(kept, fmt.Sprintf("%s volume %s in %s (%s): %s", vol.Kind, volumeName(vol), vol.Region, vol.ID, vol.Error))
			continue
		case vol.State == VolumeDeleting:
			left = true
			continue
		}
		left = true
		_, err := s.deleteVolume(ctx, vol.ID, ReasonOffboard, func(tx *sql.Tx, cur Volume) error {
			// Never one transferred since it was read.
			if cur.OwnerID != userID {
				return errNotTheirs
			}
			return s.offboardDueTx(ctx, tx, userID)
		})
		if errors.Is(err, auth.ErrNotDue) || errors.Is(err, errNotTheirs) {
			return true, nil, nil
		}
		if err != nil && !errors.Is(err, ErrVolumeState) && !errors.Is(err, ErrVolumeNotFound) {
			return true, nil, fmt.Errorf("vms: deleting volume %s: %w", vol.ID, err)
		}
	}
	return left, kept, nil
}

// errNotTheirs stops an offboarding delete of a volume or snapshot that
// was transferred to another user since it was read.
var errNotTheirs = errors.New("vms: no longer the user's")

// volumeName is the volume's name for a list: its server name, or home.
func volumeName(vol Volume) string {
	if vol.Kind == VolumeHome {
		return "home"
	}
	return vol.VMName
}

// deleteUserSnapshots deletes the user's snapshots that can be, and
// reports whether any is left to wait for, and the ones kept: a
// template's data seed, or one the provider can't delete.
func (s *Service) deleteUserSnapshots(ctx context.Context, userID string) (bool, []string, error) {
	seeds, err := s.seedSnapshots(ctx)
	if err != nil {
		return false, nil, err
	}
	snaps, err := querySnapshots(ctx, s.st.ReadDB(), `n.owner_id = ?`, userID)
	if err != nil {
		return false, nil, err
	}
	moving, err := transferringTx(ctx, s.st.ReadDB(), userID)
	if err != nil {
		return false, nil, err
	}
	left := false
	var kept []string
	for _, n := range snaps {
		switch {
		case len(seeds[n.ID]) > 0:
			kept = append(kept, fmt.Sprintf("snapshot %s: the seed of %s", n.ID, joinNames(seeds[n.ID])))
			continue
		case n.Source == SnapshotSync && moving:
			// A sync home transfer moves it.
			left = true
			continue
		case n.Error == errSnapshotUndeletable:
			kept = append(kept, fmt.Sprintf("snapshot %s: %s", n.ID, n.Error))
			continue
		case n.State == SnapshotCreating || n.State == SnapshotDeleting:
			left = true
			continue
		}
		left = true
		err := s.st.Tx(ctx, func(tx *sql.Tx) error {
			cur, err := getSnapshot(ctx, tx, n.ID)
			if err != nil || cur.State == SnapshotCreating || cur.State == SnapshotDeleting || cur.OwnerID != userID {
				return err
			}
			if err := s.offboardDueTx(ctx, tx, userID); err != nil {
				return err
			}
			if cur.Source == SnapshotSync {
				if moving, err := transferringTx(ctx, tx, userID); err != nil || moving {
					return err
				}
			}
			return s.deleteSnapshotTx(ctx, tx, cur, ReasonOffboard)
		})
		if errors.Is(err, auth.ErrNotDue) {
			return true, nil, nil
		}
		if err != nil && !errors.Is(err, ErrSnapshotNotFound) {
			return true, nil, fmt.Errorf("vms: deleting snapshot %s: %w", n.ID, err)
		}
	}
	return left, kept, nil
}

// errSnapshotUndeletable is the error of a snapshot whose provider
// can't delete it.
const errSnapshotUndeletable = "the provider can't delete snapshots"

// seedSnapshots returns the snapshots the templates' current versions
// seed data volumes or homes from, with the templates' names.
func (s *Service) seedSnapshots(ctx context.Context) (map[string][]string, error) {
	ts, err := s.tpls.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("vms: reading the templates: %w", err)
	}
	out := map[string][]string{}
	for _, t := range ts {
		for _, id := range []string{t.Settings.DataSeed.Snapshot, t.Settings.HomeSeed.Snapshot} {
			if id != "" && !slices.Contains(out[id], t.Name) {
				out[id] = append(out[id], t.Name)
			}
		}
	}
	return out, nil
}

// joinNames lists names for a sentence.
func joinNames(names []string) string {
	names = slices.Clone(names)
	slices.Sort(names)
	switch len(names) {
	case 1:
		return names[0]
	default:
		out := ""
		for i, n := range names {
			switch {
			case i == 0:
			case i == len(names)-1:
				out += " and "
			default:
				out += ", "
			}
			out += n
		}
		return out
	}
}

// deleteSyncHome deletes the user's sync home and its snapshot pool:
// every object under both prefixes, then its rows. It waits, reporting
// true, while a URL presigned for the home hasn't expired, since an
// agent could still write with it. A user without a sync home has
// nothing to delete, even without object storage.
func (s *Service) deleteSyncHome(ctx context.Context, userID string) (bool, error) {
	var rows, live, moving, stamped int
	if err := s.st.ReadDB().QueryRowContext(ctx, `SELECT (SELECT count(*) FROM sync_homes WHERE user_id = ?),
		(SELECT count(*) FROM sync_presigns WHERE user_id = ? AND expires_at > ?),
		(SELECT count(*) FROM home_transfers WHERE from_user = ? OR to_user = ?),
		(SELECT count(*) FROM sync_homes WHERE user_id = ? AND deleting_at IS NOT NULL)`,
		userID, userID, s.clock.Now().UTC(), userID, userID, userID).Scan(&rows, &live, &moving, &stamped); err != nil {
		return false, err
	}
	switch {
	case rows == 0:
		return false, nil
	case stamped > 0:
		// Its deletion started: it finishes.
	case moving > 0:
		// A transfer moves the home: what it moves isn't deleted, and
		// what it leaves is looked at once it is done.
		return true, nil
	case live > 0:
		return true, nil
	}
	unlock, err := s.lockPool(ctx, userID)
	if err != nil {
		return true, err
	}
	defer unlock()
	if stamped == 0 {
		// Before any object goes, the home is stamped as deleting, in a
		// transaction that checks once more under the lock that the
		// user is due and no transfer moves it. From then a hold, a
		// date moved or an enable no longer stops it, so no home is
		// left half deleted.
		err := s.st.Tx(ctx, func(tx *sql.Tx) error {
			if err := s.offboardDueTx(ctx, tx, userID); err != nil {
				return err
			}
			if moving, err := transferringTx(ctx, tx, userID); err != nil || moving {
				if err == nil {
					err = auth.ErrNotDue
				}
				return err
			}
			_, err := tx.ExecContext(ctx, `UPDATE sync_homes SET deleting_at = ? WHERE user_id = ?`, s.clock.Now().UTC(), userID)
			return err
		})
		if errors.Is(err, auth.ErrNotDue) {
			return true, nil
		}
		if err != nil {
			return true, err
		}
	}
	if err := s.finishSyncHome(ctx, userID); err != nil {
		return true, err
	}
	return false, nil
}

// finishSyncHome deletes a sync home stamped as deleting: its objects,
// then its rows, audited as home.delete. The caller holds the pool's
// lock.
func (s *Service) finishSyncHome(ctx context.Context, userID string) error {
	c, err := s.objClient()
	if err != nil {
		return err
	}
	for _, prefix := range []string{s.syncPrefix(userID), s.snapPrefix(userID)} {
		if err := deletePrefix(ctx, c, prefix); err != nil {
			return fmt.Errorf("vms: deleting %s: %w", prefix, err)
		}
	}
	var name string
	_ = s.st.ReadDB().QueryRowContext(ctx, `SELECT username FROM users WHERE id = ?`, userID).Scan(&name)
	return s.st.Tx(context.WithoutCancel(ctx), func(tx *sql.Tx) error {
		for _, q := range []string{`DELETE FROM sync_presigns WHERE user_id = ?`, `DELETE FROM sync_homes WHERE user_id = ?`} {
			if _, err := tx.ExecContext(ctx, q, userID); err != nil {
				return err
			}
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "home.delete", Target: homeTarget(userID, name),
			Details: map[string]any{"reason": ReasonOffboard}})
	})
}

// FinishSyncHomeDeletes finishes the sync home deletions offboarding
// started, whatever has happened to their users since: held, enabled or
// their date moved. It returns how many it finished.
func (s *Service) FinishSyncHomeDeletes(ctx context.Context) (int, error) {
	ctx = audit.WithActor(ctx, audit.System)
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT user_id FROM sync_homes WHERE deleting_at IS NOT NULL ORDER BY deleting_at, user_id`)
	if err != nil {
		return 0, err
	}
	var users []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return 0, err
		}
		users = append(users, id)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, id := range users {
		err := func() error {
			unlock, err := s.lockPool(ctx, id)
			if err != nil {
				return err
			}
			defer unlock()
			return s.finishSyncHome(ctx, id)
		}()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}

// SyncHomeDeleting reports whether offboarding started deleting the
// user's sync home and hasn't finished.
func (s *Service) SyncHomeDeleting(ctx context.Context, userID string) (bool, error) {
	return syncHomeDeletingTx(ctx, s.st.ReadDB(), userID)
}

func syncHomeDeletingTx(ctx context.Context, q rowQuerier, userID string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM sync_homes WHERE user_id = ? AND deleting_at IS NOT NULL`, userID).Scan(&n)
	return n > 0, err
}

// deletePrefix deletes every object under prefix.
func deletePrefix(ctx context.Context, c *objstore.Client, prefix string) error {
	var keys []string
	if _, _, err := c.UsageEach(ctx, prefix, 0, func(key string, _ int64) { keys = append(keys, key) }); err != nil {
		return err
	}
	for _, k := range keys {
		if err := c.Delete(ctx, k); err != nil && !objstore.IsNotFound(err) {
			return err
		}
	}
	return nil
}
