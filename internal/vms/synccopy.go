package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/objstore"
)

// snapshot_copy for sync homes (§7.9.3, §7.9.5). A server that doesn't
// hold its sync home's write lease is a reader: it restores the home and
// never pushes, so its copy is discarded with its disk at terminate.
// Under home.second_server snapshot_copy, a reader restores the home's
// latest snapshot instead of the live home, pinned when it takes its
// role at the start of its restore: the control server presigns its
// reads on the snapshot's keys (its manifest as the home's manifest,
// and the snapshot pool's blobs), so the agent's restore is the same.
// With no snapshot of the home yet it restores the live home, and its
// progress log and page say why. A snapshot a server is restoring from
// can't be deleted or pruned until its restore is done.

// Messages of a snapshot_copy reader, in its progress log and on its
// page (SyncStatus.Copy).
const (
	copyFromSnapshot = "another server holds the sync home's write lease, so this server restores a writable copy of the " +
		"home's latest snapshot (%s), which is never pushed: changes to it aren't kept, and it goes at terminate"
	copyFallback = "another server holds the sync home's write lease and the home has no snapshot yet, so this server " +
		"restores the live home instead, read-only: it is never pushed, and changes to it aren't kept"
)

// pinCopyTx records, as v takes its role at the start of its restore,
// whether it restores a snapshot_copy: a reader under snapshot_copy
// pins the home's latest available snapshot, or the live home when
// there is none, with a line in its progress log; anything else pins
// nothing.
func (s *Service) pinCopyTx(ctx context.Context, tx *sql.Tx, v VM, set config.TemplateSettings, role string) error {
	if role != SyncReader || set.Home.SecondServer != "snapshot_copy" {
		_, err := tx.ExecContext(ctx, `UPDATE vms SET sync_copy = 0, sync_copy_snapshot_id = NULL WHERE id = ?`, v.ID)
		return err
	}
	latest, err := querySnapshots(ctx, tx, `n.owner_id = ? AND n.source = 'sync' AND n.state = 'available'`, v.OwnerID)
	if err != nil {
		return err
	}
	var pin any
	msg := copyFallback
	if len(latest) > 0 {
		pin, msg = latest[0].ID, fmt.Sprintf(copyFromSnapshot, latest[0].ID)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE vms SET sync_copy = 1, sync_copy_snapshot_id = ? WHERE id = ?`, pin, v.ID); err != nil {
		return err
	}
	return s.eventTx(ctx, tx, v.ID, "sync", msg)
}

// copySnapshotOf returns the snapshot the server restores a
// snapshot_copy from, "" for none.
func (s *Service) copySnapshotOf(ctx context.Context, vmID string) (string, error) {
	var id sql.NullString
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT sync_copy_snapshot_id FROM vms WHERE id = ? AND sync_copy = 1`, vmID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id.String, err
}

// presignCopyOp presigns a snapshot_copy reader's read on the owner's
// snapshot snapID: the home's manifest is the snapshot's, and its blobs
// and their listing are the pool's. A write is refused.
func (s *Service) presignCopyOp(c *objstore.Client, ownerID, snapID string, op homesync.Op) (homesync.Signed, error) {
	if op.Writes() {
		return homesync.Signed{}, ErrNotLeaseHolder
	}
	if op.Key == homesync.ManifestKey {
		op.Key = homesync.SnapshotManifestKey(snapID)
	}
	return homesync.PresignOp(c, s.snapPrefix(ownerID), op, SyncURLTTL)
}

// copyMessage is a server's snapshot_copy message, "" for a server that
// restores no copy.
func copyMessage(copied bool, snapID string) string {
	switch {
	case !copied:
		return ""
	case snapID == "":
		return copyFallback
	}
	return fmt.Sprintf(copyFromSnapshot, snapID)
}
