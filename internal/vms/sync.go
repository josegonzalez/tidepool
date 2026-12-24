package vms

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/objstore"
	"github.com/josegonzalez/tidepool/internal/providers"
)

// Sync home mode (§7.9.5). A sync home lives in the configured object
// storage under its owner's prefix (homesync.Prefix). The agent restores
// it at each start (the sync_restore step), pushes it every
// sync.push_interval while it holds the write lease, and the control
// server asks it for a final push over its tunnel before a stop or a
// terminate.
//
// The agent never holds the object storage keys: it asks the control
// server to presign each request (PresignSync), which checks the key is
// the server owner's and of a home's shape, and gives PUT and DELETE
// only to the lease holder once its restore succeeded. Each PUT URL is
// recorded until it expires (SyncURLTTL), and counts with the home's
// last measured size and object count: a push's home must fit home.size,
// what object storage could hold at once twice home.size (one full
// replacement), and its growth the storage quota. A blob's PUT signs its
// SHA-256. A push report from the holder measures the prefix, at most
// once a minute and only after writes.
//
// The write lease is a row per user (sync_homes), taken with a
// conditional update when a server's restore begins: the first server
// gets it, and others restore read-only and never push. It passes on
// only once its holder's instance is stopped or destroyed (after the
// final push). The old holder's agent is gone by then, but URLs it was
// given and kept off the server can still overwrite the home until they
// expire, within SyncURLTTL; only the owner's own home is affected. A
// running reader isn't promoted; it takes the lease at its next start.
// A stop whose final push fails after its retries keeps the lease
// (unpushed) until a later push succeeds; a terminate tries for up to
// FinalPushLimit, then puts the server back with a message (a system
// terminate stops it instead). A stopped or failed holder with unpushed
// changes is never destroyed unless an admin forces a terminate, which
// drops the lease without a push.

// Sync roles of a server.
const (
	SyncWriter = "writer"
	SyncReader = "reader"
)

const (
	// SyncURLTTL is how long a presigned URL lives.
	SyncURLTTL = 5 * time.Minute
	// MaxSyncBatch is the most operations one presign may ask for.
	MaxSyncBatch = 200
	// MaxSyncObjects is the most objects a sync home may hold, which
	// bounds the listing that measures it: a push past it is refused.
	MaxSyncObjects = 200_000
	// FinalPushLimit is how long a terminate tries the holder's final
	// push before it puts the server back.
	FinalPushLimit = 15 * time.Minute
	// measureTimeout bounds the listing that measures a home.
	measureTimeout = 2 * time.Minute
	// measureEvery is how often a home may be measured.
	measureEvery = time.Minute
)

// maxObjects is the most objects a sync home may hold: MaxSyncObjects
// unless a test set another.
func (s *Service) maxObjects() int64 {
	if s.syncObjects > 0 {
		return int64(s.syncObjects)
	}
	return MaxSyncObjects
}

// objectsCounted is the most keys a measurement counts; a home past it
// is recorded at it, which refuses new objects but not deletes.
func (s *Service) objectsCounted() int64 { return s.maxObjects() + MaxSyncBatch }

// StepSyncRestore restores a sync home (§7.9.5), after the account step,
// which makes the home's directory.
const StepSyncRestore = "sync_restore"

// errSyncSkipped is a system terminate of a stopped holder with unpushed
// changes, which is skipped.
var errSyncSkipped = errors.New("vms: the server holds unpushed changes to its sync home")

var (
	// ErrNotSync means the server's template doesn't use sync home mode.
	ErrNotSync = errors.New("vms: the server's home isn't a sync home")
	// ErrNotLeaseHolder means a write was asked by a server that doesn't
	// hold the home's write lease, or whose restore hasn't finished.
	ErrNotLeaseHolder = errors.New("vms: the server doesn't hold the home's write lease")
	// ErrNoObjectStorage means storage.object_storage isn't configured.
	ErrNoObjectStorage = errors.New("vms: sync home mode needs storage.object_storage (endpoint, bucket and keys)")
)

// SyncLimitError is a presign refused because it would take the home
// past one of its limits. It is safe to show.
type SyncLimitError struct{ Message string }

func (e *SyncLimitError) Error() string { return "vms: " + e.Message }

// SyncUnpushedError is a terminate of a stopped server that holds its
// home's write lease with changes it couldn't push.
type SyncUnpushedError struct{}

func (e *SyncUnpushedError) Error() string { return "vms: " + e.Message() }

// Message is safe to show.
func (e *SyncUnpushedError) Message() string {
	return "the server holds changes to your sync home it couldn't push before it stopped; start it so it can push them, " +
		"or ask an admin to force the terminate, which loses them"
}

// SyncLease is a server's role in its home's write lease.
type SyncLease struct {
	// Role is SyncWriter or SyncReader.
	Role string
	// Unpushed is set for a holder that stopped with changes its final
	// push couldn't store: it pushes them instead of restoring.
	Unpushed bool
	// Ready is set for a holder whose restore succeeded: it may write.
	Ready bool
}

// SyncPlan is what a sync home server's agent needs (§7.9.5).
type SyncPlan struct {
	// Home is the home's directory.
	Home         string
	PushInterval time.Duration
	Excludes     []string
	// MaxBytes is the template's home.size, which caps a push.
	MaxBytes int64
}

// SyncReport is what the agent reports of a restore or a push.
type SyncReport struct {
	// Kind is homesync.OpRestore or homesync.OpPush.
	Kind     string
	OK       bool
	Error    string
	Result   homesync.Result
	Warnings []string
}

// SyncStatus is a sync home server's sync state, for its page and the
// API.
type SyncStatus struct {
	// Role is the server's role at its last restore, "" before one.
	Role string
	// HolderID and HolderName name the server holding the home's write
	// lease, if any, since LeaseSince.
	HolderID   string
	HolderName string
	LeaseSince time.Time
	// Unpushed is set when the holder stopped with changes it couldn't
	// push.
	Unpushed bool
	// RestoredAt and PushedAt are the server's last restore and push.
	RestoredAt time.Time
	PushedAt   time.Time
	// HomePushedAt is the home's last push, by HomePushedBy.
	HomePushedAt time.Time
	HomePushedBy string
	// Bytes is the home's size in object storage, as last measured.
	Bytes int64
	// Error is the server's last sync error, and Attention a terminate's
	// that couldn't push in time.
	Error     string
	Attention string
}

// homeTarget is a sync home's audit target.
func homeTarget(userID, username string) audit.Target {
	return audit.Target{Type: "home", ID: userID, Name: "sync home of " + username}
}

// objClient returns a client for the configured object storage.
func (s *Service) objClient() (*objstore.Client, error) {
	o := s.cfg().Storage.ObjectStorage
	c, err := objstore.New(objstore.Config{Endpoint: o.Endpoint, Bucket: o.Bucket, Region: o.Region,
		AccessKeyID: o.AccessKeyID.Reveal(), SecretAccessKey: o.SecretAccessKey.Reveal()}, s.clock.Now, s.objHTTP)
	if errors.Is(err, objstore.ErrNotConfigured) {
		return nil, ErrNoObjectStorage
	}
	return c, err
}

// syncPrefix is the object storage prefix of the user's home.
func (s *Service) syncPrefix(userID string) string {
	return homesync.Prefix(s.cfg().Storage.ObjectStorage.Prefix, userID)
}

// syncVM returns the server and its template settings, ErrNotSync when
// its home isn't a sync home.
func (s *Service) syncVM(ctx context.Context, vmID string) (VM, config.TemplateSettings, error) {
	v, err := s.Get(ctx, vmID)
	if err != nil {
		return VM{}, config.TemplateSettings{}, err
	}
	set, err := s.settings(ctx, versions{}, v)
	if err != nil {
		return VM{}, config.TemplateSettings{}, err
	}
	if set.Home.Mode != "sync" || v.OwnerID == "" {
		return VM{}, config.TemplateSettings{}, ErrNotSync
	}
	return v, set, nil
}

// HomeExcludes returns the user's own exclude patterns.
func (s *Service) HomeExcludes(ctx context.Context, userID string) ([]string, error) {
	var raw string
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT home_excludes FROM users WHERE id = ?`, userID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	if json.Unmarshal([]byte(raw), &out) != nil {
		return nil, nil
	}
	return out, nil
}

// SyncExcludes returns the exclude patterns of the server's home: its
// template version's home.excludes and its owner's own. Snapshots of a
// sync home leave out the same paths (§7.29).
func (s *Service) SyncExcludes(ctx context.Context, v VM) ([]string, error) {
	set, err := s.settings(ctx, versions{}, v)
	if err != nil {
		return nil, err
	}
	user, err := s.HomeExcludes(ctx, v.OwnerID)
	if err != nil {
		return nil, err
	}
	return homesync.Excludes(set, user), nil
}

// SyncHomeIsNew reports whether the user's sync home is new: nothing was
// ever pushed, so its prefix has no manifest (§7.9.2.1).
func (s *Service) SyncHomeIsNew(ctx context.Context, userID string) (bool, error) {
	c, err := s.objClient()
	if err != nil {
		return false, err
	}
	ok, err := c.Exists(ctx, s.syncPrefix(userID)+homesync.ManifestKey)
	return !ok, err
}

// syncPlan is the plan's sync block for a sync home server, nil for any
// other.
func (s *Service) syncPlan(ctx context.Context, ownerID, login string, set config.TemplateSettings) (*SyncPlan, error) {
	if set.Home.Mode != "sync" {
		return nil, nil
	}
	user, err := s.HomeExcludes(ctx, ownerID)
	if err != nil {
		return nil, err
	}
	return &SyncPlan{Home: "/home/" + login, PushInterval: time.Duration(set.Sync.PushInterval),
		Excludes: homesync.Excludes(set, user), MaxBytes: int64(set.Home.Size)}, nil
}

// syncRow is a user's sync_homes row.
type syncRow struct {
	holder     string
	ready      bool
	unpushed   bool
	measured   int64
	keys       int64
	measuredAt sql.NullTime
	writtenAt  sql.NullTime
}

// ensureSyncRowTx makes the user's sync_homes row when it is missing,
// and reads it.
func (s *Service) ensureSyncRowTx(ctx context.Context, tx *sql.Tx, userID string) (syncRow, error) {
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO sync_homes (user_id, updated_at) VALUES (?, ?)`,
		userID, s.clock.Now().UTC()); err != nil {
		return syncRow{}, err
	}
	return readSyncRow(ctx, tx, userID)
}

func readSyncRow(ctx context.Context, q rowQuerier, userID string) (syncRow, error) {
	var r syncRow
	var holder sql.NullString
	err := q.QueryRowContext(ctx, `SELECT lease_vm_id, lease_ready, unpushed, measured_bytes, measured_keys, measured_at, written_at
		FROM sync_homes WHERE user_id = ?`, userID).Scan(&holder, &r.ready, &r.unpushed, &r.measured, &r.keys, &r.measuredAt, &r.writtenAt)
	if errors.Is(err, sql.ErrNoRows) {
		return syncRow{}, nil
	}
	r.holder = holder.String
	return r, err
}

// SyncLeaseOf returns the server's role in its home's write lease. With
// take, a server whose restore is beginning (it is provisioning or
// bootstrapping) takes the lease when no live server holds it, audited
// as home.lease_take.
func (s *Service) SyncLeaseOf(ctx context.Context, vmID string, take bool) (SyncLease, error) {
	v, _, err := s.syncVM(ctx, vmID)
	if err != nil {
		return SyncLease{}, err
	}
	live := []State{StateProvisioning, StateBootstrapping, StateRunning, StateStopping, StateTerminating}
	if take {
		live = []State{StateProvisioning, StateBootstrapping}
	}
	if !slices.Contains(live, v.State) {
		return SyncLease{}, ErrState
	}
	var out SyncLease
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		r, err := s.ensureSyncRowTx(ctx, tx, v.OwnerID)
		if err != nil {
			return err
		}
		if take && r.holder != v.ID {
			free := r.holder == ""
			if !free {
				var state string
				err := tx.QueryRowContext(ctx, `SELECT state FROM vms WHERE id = ?`, r.holder).Scan(&state)
				switch {
				case errors.Is(err, sql.ErrNoRows) || state == string(StateTerminated):
					// A holder that is gone holds nothing.
					free = true
				case err != nil:
					return err
				}
			}
			if free {
				if err := s.takeLeaseTx(ctx, tx, v, r.holder); err != nil {
					return err
				}
				r = syncRow{holder: v.ID}
			}
		}
		out.Role = SyncReader
		if r.holder == v.ID {
			out = SyncLease{Role: SyncWriter, Unpushed: r.unpushed, Ready: r.ready}
		}
		if take {
			_, err = tx.ExecContext(ctx, `UPDATE vms SET sync_role = ? WHERE id = ?`, out.Role, v.ID)
		}
		return err
	})
	return out, err
}

// takeLeaseTx gives the lease to v, when it is still held by was ("" for
// none), audited as home.lease_take.
func (s *Service) takeLeaseTx(ctx context.Context, tx *sql.Tx, v VM, was string) error {
	now := s.clock.Now().UTC()
	res, err := tx.ExecContext(ctx, `UPDATE sync_homes SET lease_vm_id = ?, lease_since = ?, lease_ready = 0, unpushed = 0,
		final_since = NULL, updated_at = ? WHERE user_id = ? AND coalesce(lease_vm_id, '') = ?`,
		v.ID, now, now, v.OwnerID, was)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errors.New("vms: the home's write lease changed while it was taken")
	}
	details := map[string]any{"vm": v.ID, "vm_name": v.Name}
	if was != "" {
		details["from_vm"] = was
	}
	if err := s.rec.RecordTx(audit.WithActor(ctx, audit.System), tx, audit.Entry{Action: "home.lease_take",
		Target: homeTarget(v.OwnerID, v.OwnerName), Details: details}); err != nil {
		return err
	}
	return s.eventTx(ctx, tx, v.ID, "sync", "took the sync home's write lease: this server pushes the home")
}

// releaseLeaseTx drops v's lease, when it holds it, audited as action
// (home.lease_release, or home.lease_force by the actor in ctx) with
// reason.
func (s *Service) releaseLeaseTx(ctx context.Context, tx *sql.Tx, v VM, action, reason string) error {
	now := s.clock.Now().UTC()
	res, err := tx.ExecContext(ctx, `UPDATE sync_homes SET lease_vm_id = NULL, lease_since = NULL, lease_ready = 0, unpushed = 0,
		final_since = NULL, updated_at = ? WHERE user_id = ? AND lease_vm_id = ?`, now, v.OwnerID, v.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	if action != "home.lease_force" {
		ctx = audit.WithActor(ctx, audit.System)
	}
	if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: action, Target: homeTarget(v.OwnerID, v.OwnerName),
		Details: map[string]any{"vm": v.ID, "vm_name": v.Name, "reason": reason}}); err != nil {
		return err
	}
	return s.eventTx(ctx, tx, v.ID, "sync", "released the sync home's write lease ("+reason+")")
}

// PresignSync presigns ops on the server owner's home for its agent
// (§7.9.5). Writes need the lease and a finished restore, and PUTs must
// keep the home within its limits (allowWritesTx); each is recorded
// until its URL expires.
func (s *Service) PresignSync(ctx context.Context, vmID string, ops []homesync.Op) ([]homesync.Signed, error) {
	if len(ops) == 0 || len(ops) > MaxSyncBatch {
		return nil, &InvalidError{Field: "ops", Problem: fmt.Sprintf("must have 1 to %d operations", MaxSyncBatch)}
	}
	v, set, err := s.syncVM(ctx, vmID)
	if err != nil {
		return nil, err
	}
	if !slices.Contains([]State{StateProvisioning, StateBootstrapping, StateRunning, StateStopping, StateTerminating}, v.State) {
		return nil, ErrState
	}
	c, err := s.objClient()
	if err != nil {
		return nil, err
	}
	var writes bool
	for i, op := range ops {
		if err := homesync.CheckOp(op); err != nil {
			return nil, &InvalidError{Field: fmt.Sprintf("ops[%d]", i), Problem: err.Error()}
		}
		if op.Writes() {
			writes = true
		}
	}
	if writes {
		if err := s.st.Tx(ctx, func(tx *sql.Tx) error { return s.allowWritesTx(ctx, tx, v, set, ops) }); err != nil {
			return nil, err
		}
	}
	prefix := s.syncPrefix(v.OwnerID)
	out := make([]homesync.Signed, len(ops))
	for i, op := range ops {
		if out[i], err = homesync.PresignOp(c, prefix, op, SyncURLTTL); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// allowWritesTx checks that v may make ops' writes on its home, and
// records their PUTs until their URLs expire. The pushed home (the PUTs'
// home_bytes) must fit home.size; the objects measured and presigned
// MaxSyncObjects, the manifest aside, as it replaces itself; what
// object storage could hold, measured and presigned, twice home.size,
// so one push can replace the whole home before its old blobs go; and
// the home's growth the storage quota, which counts its measured size.
func (s *Service) allowWritesTx(ctx context.Context, tx *sql.Tx, v VM, set config.TemplateSettings, ops []homesync.Op) error {
	now := s.clock.Now().UTC()
	if _, err := tx.ExecContext(ctx, `DELETE FROM sync_presigns WHERE user_id = ? AND expires_at <= ?`, v.OwnerID, now); err != nil {
		return err
	}
	r, err := readSyncRow(ctx, tx, v.OwnerID)
	if err != nil {
		return err
	}
	if r.holder != v.ID || !r.ready {
		return ErrNotLeaseHolder
	}
	var putBytes, newKeys, homeBytes int64
	for _, op := range ops {
		if op.Op != objstore.OpPut {
			continue
		}
		putBytes += op.Size
		if op.Key != homesync.ManifestKey {
			newKeys++
		}
		homeBytes = max(homeBytes, op.HomeBytes, op.Size)
	}
	if putBytes > 0 || newKeys > 0 {
		var pendBytes, pendKeys int64
		if err := tx.QueryRowContext(ctx, `SELECT coalesce(sum(bytes), 0), coalesce(sum(key != ?), 0) FROM sync_presigns
			WHERE user_id = ?`, homesync.ManifestKey, v.OwnerID).Scan(&pendBytes, &pendKeys); err != nil {
			return err
		}
		size := int64(set.Home.Size)
		switch {
		case newKeys > 0 && r.keys+pendKeys+newKeys > s.maxObjects():
			return &SyncLimitError{Message: fmt.Sprintf("the sync home would hold more than %d objects; add excludes or remove files",
				s.maxObjects())}
		case homeBytes > size:
			return &SyncLimitError{Message: fmt.Sprintf("the sync home would hold %s, over its %s size; add excludes or remove files",
				config.HumanSize(homeBytes), config.HumanSize(size))}
		case r.measured+pendBytes+putBytes > 2*size:
			return &SyncLimitError{Message: fmt.Sprintf("object storage would hold %s of this sync home, over twice its %s size; "+
				"wait a few minutes for the pushes in progress to finish", config.HumanSize(r.measured+pendBytes+putBytes),
				config.HumanSize(size))}
		}
		if s.quotas != nil {
			if err := s.quotas.CheckStorageTx(ctx, tx, v.OwnerID, max(0, homeBytes-r.measured)); err != nil {
				return err
			}
		}
		expires := now.Add(SyncURLTTL)
		for _, op := range ops {
			if op.Op != objstore.OpPut {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO sync_presigns (user_id, key, bytes, expires_at) VALUES (?, ?, ?, ?)`,
				v.OwnerID, op.Key, op.Size, expires); err != nil {
				return err
			}
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE sync_homes SET written_at = ?, updated_at = ? WHERE user_id = ?`, now, now, v.OwnerID)
	return err
}

// ReportSync records the agent's report of a restore or a push. A
// restore that succeeded lets its holder write. A push is the lease
// holder's only; one that succeeded is measured (measure), and fails
// when the manifest it stored is over home.size.
func (s *Service) ReportSync(ctx context.Context, vmID string, r SyncReport) error {
	if r.Kind != homesync.OpRestore && r.Kind != homesync.OpPush {
		return &InvalidError{Field: "kind", Problem: "must be restore or push"}
	}
	v, set, err := s.syncVM(ctx, vmID)
	if err != nil {
		return err
	}
	row, err := readSyncRow(ctx, s.st.ReadDB(), v.OwnerID)
	if err != nil {
		return err
	}
	if r.Kind == homesync.OpPush && row.holder != v.ID {
		return ErrNotLeaseHolder
	}
	now := s.clock.Now().UTC()
	msg := Printable(r.Error, 1024)
	if r.OK && len(r.Warnings) > 0 {
		msg = Printable(fmt.Sprintf("%d files were left out: %s", len(r.Warnings), strings.Join(r.Warnings, "; ")), 1024)
	}
	var m measurement
	if r.OK && r.Kind == homesync.OpPush {
		m = s.measure(ctx, v, set, row)
		if m.over != "" {
			r.OK, msg = false, m.over
		}
	}
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := s.ensureSyncRowTx(ctx, tx, v.OwnerID); err != nil {
			return err
		}
		if m.done {
			if _, err := tx.ExecContext(ctx, `UPDATE sync_homes SET measured_bytes = ?, measured_keys = ?, measured_at = ?
				WHERE user_id = ?`, m.bytes, m.keys, m.at, v.OwnerID); err != nil {
				return err
			}
		}
		if !r.OK {
			if _, err := tx.ExecContext(ctx, `UPDATE vms SET sync_error = ? WHERE id = ?`, nullStr(msg), v.ID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE sync_homes SET last_error = ?, last_error_at = ?, updated_at = ? WHERE user_id = ?`,
				nullStr(msg), now, now, v.OwnerID); err != nil {
				return err
			}
			return s.eventTx(ctx, tx, v.ID, "sync", "the home's "+r.Kind+" failed: "+msg)
		}
		if r.Kind == homesync.OpRestore {
			if _, err := tx.ExecContext(ctx, `UPDATE vms SET sync_restored_at = ?, sync_error = NULL WHERE id = ?`, now, v.ID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE sync_homes SET lease_ready = 1, updated_at = ? WHERE user_id = ? AND lease_vm_id = ?`,
				now, v.OwnerID, v.ID); err != nil {
				return err
			}
			detail := fmt.Sprintf("restored the home: %d files, %s", r.Result.Files, config.FormatSize(r.Result.Bytes))
			if r.Result.New {
				detail = "the sync home is new: nothing was pushed before"
			}
			return s.eventTx(ctx, tx, v.ID, "sync", detail)
		}
		// A push that succeeded ends a stopped terminate's message.
		if _, err := tx.ExecContext(ctx, `UPDATE vms SET sync_pushed_at = ?, sync_error = ?, sync_attention = NULL WHERE id = ?`,
			now, nullStr(msg), v.ID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE sync_homes SET last_push_at = ?, last_push_vm_id = ?, last_error = ?, last_error_at = ?,
			unpushed = 0, updated_at = ? WHERE user_id = ? AND lease_vm_id = ?`, now, v.ID, nullStr(msg), nullTime(msg != "", now), now,
			v.OwnerID, v.ID)
		return err
	})
}

// measurement is a push report's measure of its home.
type measurement struct {
	// done is set when the home was measured, at at, to bytes in keys.
	done  bool
	at    time.Time
	bytes int64
	keys  int64
	// over is the message of a stored manifest over home.size.
	over string
}

// measure lists the home's prefix with the control server's keys, for
// the size the storage quota counts, and reads its manifest, whose size
// must fit home.size. It runs only when write URLs were presigned since
// the last measure, at most once a measureEvery and one at a time for a
// home; otherwise it measures nothing.
func (s *Service) measure(ctx context.Context, v VM, set config.TemplateSettings, row syncRow) measurement {
	now := s.clock.Now().UTC()
	if !row.writtenAt.Valid || (row.measuredAt.Valid && (!row.writtenAt.Time.After(row.measuredAt.Time) ||
		now.Sub(row.measuredAt.Time) < measureEvery)) {
		return measurement{}
	}
	mu, _ := s.measuring.LoadOrStore(v.OwnerID, &sync.Mutex{})
	if !mu.(*sync.Mutex).TryLock() {
		return measurement{}
	}
	defer mu.(*sync.Mutex).Unlock()
	c, err := s.objClient()
	if err != nil {
		return measurement{}
	}
	mctx, cancel := context.WithTimeout(ctx, measureTimeout)
	defer cancel()
	prefix := s.syncPrefix(v.OwnerID)
	out := measurement{at: now}
	if body, err := c.Open(mctx, prefix+homesync.ManifestKey); err == nil {
		man, err := homesync.ReadManifest(body)
		_ = body.Close()
		if size := int64(set.Home.Size); err == nil && man.Bytes() > size {
			out.over = fmt.Sprintf("the pushed home holds %s, over its %s size; add excludes or remove files",
				config.HumanSize(man.Bytes()), config.HumanSize(size))
		}
	}
	keys, bytes, err := c.UsageMax(mctx, prefix, int(s.objectsCounted()))
	switch {
	case errors.Is(err, objstore.ErrTooManyKeys):
		out.done, out.keys, out.bytes = true, s.objectsCounted(), row.measured
	case err != nil:
		s.log.Warn("vms: measuring a sync home", "vm", v.ID, "error", err.Error())
	default:
		out.done, out.keys, out.bytes = true, int64(keys), bytes
	}
	return out
}

// nullTime is t when ok, else NULL.
func nullTime(ok bool, t time.Time) sql.NullTime { return sql.NullTime{Time: t, Valid: ok} }

// SyncStatusOf returns the server's sync state; ErrNotSync when its home
// isn't a sync home, or its template version is gone.
func (s *Service) SyncStatusOf(ctx context.Context, v VM) (SyncStatus, error) {
	set, err := s.settings(ctx, versions{}, v)
	if err != nil || set.Home.Mode != "sync" {
		return SyncStatus{}, ErrNotSync
	}
	var st SyncStatus
	var restored, pushed, since, homePushed sql.NullTime
	var vmErr, attention, holder, holderName, pushedBy sql.NullString
	err = s.st.ReadDB().QueryRowContext(ctx, `SELECT v.sync_role, v.sync_restored_at, v.sync_pushed_at, v.sync_error, v.sync_attention,
		h.lease_vm_id, hv.name, h.lease_since, coalesce(h.unpushed, 0), h.last_push_at, pv.name, coalesce(h.measured_bytes, 0)
		FROM vms v LEFT JOIN sync_homes h ON h.user_id = v.owner_id LEFT JOIN vms hv ON hv.id = h.lease_vm_id
		LEFT JOIN vms pv ON pv.id = h.last_push_vm_id WHERE v.id = ?`, v.ID).
		Scan(&st.Role, &restored, &pushed, &vmErr, &attention, &holder, &holderName, &since, &st.Unpushed, &homePushed, &pushedBy,
			&st.Bytes)
	if errors.Is(err, sql.ErrNoRows) {
		return SyncStatus{}, ErrNotFound
	}
	if err != nil {
		return SyncStatus{}, err
	}
	st.RestoredAt, st.PushedAt, st.LeaseSince, st.HomePushedAt = restored.Time, pushed.Time, since.Time, homePushed.Time
	st.Error, st.Attention, st.HolderID, st.HolderName, st.HomePushedBy = vmErr.String, attention.String, holder.String,
		holderName.String, pushedBy.String
	return st, nil
}

// keepUnpushed is the cleanup of a failed server that holds its home's
// lease with changes it couldn't push: its instance is stopped, never
// destroyed, and it becomes stopped with a message, keeping the lease,
// so an admin decides (start it to push, or force a terminate). It
// reports whether it kept the server.
func (s *Service) keepUnpushed(ctx context.Context, v VM) (bool, error) {
	if v.OwnerID == "" {
		return false, nil
	}
	r, err := readSyncRow(ctx, s.st.ReadDB(), v.OwnerID)
	if err != nil || r.holder != v.ID || !r.unpushed {
		return false, err
	}
	if v.InstanceID != "" {
		if _, err := s.call(ctx, v, providers.Request{Mode: providers.ModeStop, InstanceID: v.InstanceID, Region: v.Region}, ""); err != nil {
			return false, err
		}
	}
	msg := "the server failed holding changes to its sync home it couldn't push, so it is stopped with its instance kept and " +
		"nothing is lost; start it so it pushes them, or ask an admin to force a terminate, which loses them"
	wctx := context.WithoutCancel(ctx)
	return true, s.feed.Tx(wctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		cur, err := get(wctx, tx, v.ID)
		if err != nil || cur.State != StateFailed {
			return err
		}
		if cur, err = s.setStateTx(wctx, tx, cur, StateStopped, ""); err != nil {
			return err
		}
		if _, err := tx.ExecContext(wctx, `UPDATE vms SET sync_attention = ? WHERE id = ?`, msg, v.ID); err != nil {
			return err
		}
		if err := s.eventTx(wctx, tx, v.ID, "sync", msg); err != nil {
			return err
		}
		if err := s.rec.RecordTx(audit.WithActor(wctx, audit.System), tx, audit.Entry{Action: "vm.stop", Target: target(cur),
			Details: map[string]any{"reason": "sync_unpushed"}}); err != nil {
			return err
		}
		return record(s.entry(wctx, cur, "vm.stopped", "stopped  it failed holding unpushed sync home changes"))
	})
}

// errNoSyncPush means the control server can't ask agents to push.
var errNoSyncPush = errors.New("the control server can't reach the server's agent to push its home")

// needsFinalPush reports whether v holds its home's write lease with a
// finished restore: its home must be pushed before its instance stops
// or goes.
func (s *Service) needsFinalPush(ctx context.Context, v VM) (bool, error) {
	if v.OwnerID == "" {
		return false, nil
	}
	set, err := s.settings(ctx, versions{}, v)
	if err != nil || set.Home.Mode != "sync" {
		return false, nil // a server whose template is gone has no sync home to push
	}
	r, err := readSyncRow(ctx, s.st.ReadDB(), v.OwnerID)
	return r.holder == v.ID && r.ready, err
}

// finalPush asks v's agent to push its home now, over its tunnel.
func (s *Service) finalPush(ctx context.Context, v VM) error {
	if s.syncPush == nil {
		return errNoSyncPush
	}
	s.event(ctx, v.ID, "sync", "pushing the home before the server goes")
	pctx, cancel := context.WithTimeout(ctx, finalPushTimeout)
	defer cancel()
	return s.syncPush(pctx, v.ID)
}

// finalPushTimeout bounds one attempt of a final push.
const finalPushTimeout = 10 * time.Minute

// afterStop settles v's lease once its stop finished: a holder whose
// final push succeeded, or whose restore never did, releases it; one
// whose push failed keeps it, unpushed, until a later push succeeds.
func (s *Service) afterStop(ctx context.Context, v VM, pushErr error) {
	ctx = context.WithoutCancel(ctx)
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		r, err := readSyncRow(ctx, tx, v.OwnerID)
		if err != nil || r.holder != v.ID {
			return err
		}
		if pushErr == nil || !r.ready {
			return s.releaseLeaseTx(ctx, tx, v, "home.lease_release", "stop")
		}
		return s.keepUnpushedTx(ctx, tx, v, "the home's final push failed, so this server keeps the write lease until a later "+
			"push succeeds: "+Printable(pushErr.Error(), 512))
	})
	if err != nil {
		s.log.Error("vms: settling a stopped server's sync lease", "vm", v.ID, "error", err.Error())
	}
}

// stoppedUnpushedTx is afterStop for a holder that stopped without a
// final push, as its agent powered it off: a holder whose restore
// finished keeps the lease, unpushed; one whose restore didn't releases
// it.
func (s *Service) stoppedUnpushedTx(ctx context.Context, tx *sql.Tx, v VM, why string) error {
	if v.OwnerID == "" {
		return nil
	}
	r, err := readSyncRow(ctx, tx, v.OwnerID)
	if err != nil || r.holder != v.ID {
		return err
	}
	if !r.ready {
		return s.releaseLeaseTx(ctx, tx, v, "home.lease_release", "stop")
	}
	return s.keepUnpushedTx(ctx, tx, v, why+", so this server keeps the write lease until a later push succeeds")
}

// keepUnpushedTx marks v's lease unpushed with msg: it keeps the lease
// until a later push succeeds.
func (s *Service) keepUnpushedTx(ctx context.Context, tx *sql.Tx, v VM, msg string) error {
	now := s.clock.Now().UTC()
	if _, err := tx.ExecContext(ctx, `UPDATE sync_homes SET unpushed = 1, last_error = ?, last_error_at = ?, updated_at = ?
		WHERE user_id = ? AND lease_vm_id = ?`, msg, now, now, v.OwnerID, v.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE vms SET sync_error = ? WHERE id = ?`, msg, v.ID); err != nil {
		return err
	}
	return s.eventTx(ctx, tx, v.ID, "sync", msg)
}

// syncTerminateTx runs in a terminate's transaction, with the server as
// it was before. A stopped holder whose restore finished has changes it
// couldn't push (its stop would have released the lease otherwise) and
// no agent to push them: it refuses unless forced, and a system
// terminate (system) skips it with errSyncSkipped. A forced terminate
// drops the lease. A holder whose restore finished records the state to
// go back to should its final push fail, and whether the system asked.
func (s *Service) syncTerminateTx(ctx context.Context, tx *sql.Tx, prev VM, force, system bool) error {
	if prev.OwnerID == "" {
		return nil
	}
	set, err := s.settings(ctx, versions{}, prev)
	if err != nil || set.Home.Mode != "sync" {
		return nil
	}
	r, err := readSyncRow(ctx, tx, prev.OwnerID)
	if err != nil || r.holder != prev.ID {
		return err
	}
	if force {
		return s.releaseLeaseTx(ctx, tx, prev, "home.lease_force", "forced terminate")
	}
	if prev.State == StateStopped && (r.unpushed || r.ready) {
		if system {
			return errSyncSkipped
		}
		return &SyncUnpushedError{}
	}
	if !r.ready {
		return nil
	}
	back := StateStopped
	if prev.State == StateRunning || prev.State == StateBootstrapping || prev.State == StateFailed {
		back = prev.State
	}
	if _, err := tx.ExecContext(ctx, `UPDATE sync_homes SET final_since = NULL WHERE user_id = ?`, prev.OwnerID); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE vms SET sync_return_state = ?, sync_system = ?, sync_attention = NULL WHERE id = ?`,
		string(back), system, prev.ID)
	return err
}

// syncSkippedTx records a system terminate skipped for a stopped holder
// with unpushed changes, with a warning the first time.
func (s *Service) syncSkippedTx(ctx context.Context, tx *sql.Tx, v VM, reason string) error {
	msg := "a " + reason + " terminate was skipped: the server holds changes to its sync home it couldn't push; " +
		"start it so it pushes them, or ask an admin to force the terminate, which loses them"
	var cur sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT sync_attention FROM vms WHERE id = ?`, v.ID).Scan(&cur); err != nil {
		return err
	}
	if cur.String == msg {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE vms SET sync_attention = ? WHERE id = ?`, msg, v.ID); err != nil {
		return err
	}
	return s.eventTx(ctx, tx, v.ID, "sync", msg)
}

// terminatePush is the final push of a terminating holder. It reports
// done when the terminate goes on (the push succeeded and the lease is
// released) and false when the server went back to its state before,
// as its push kept failing for FinalPushLimit; a failure before then is
// a jobs.Defer error, tried again.
func (s *Service) terminatePush(ctx context.Context, v VM, deferErr func(string) error) (bool, error) {
	wctx := context.WithoutCancel(ctx)
	now := s.clock.Now().UTC()
	var since time.Time
	err := s.st.Tx(wctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(wctx, `UPDATE sync_homes SET final_since = coalesce(final_since, ?) WHERE user_id = ?`,
			now, v.OwnerID); err != nil {
			return err
		}
		return tx.QueryRowContext(wctx, `SELECT final_since FROM sync_homes WHERE user_id = ?`, v.OwnerID).Scan(&since)
	})
	if err != nil {
		return false, err
	}
	perr := s.finalPush(ctx, v)
	if perr == nil {
		return true, s.st.Tx(wctx, func(tx *sql.Tx) error {
			return s.releaseLeaseTx(wctx, tx, v, "home.lease_release", "terminate")
		})
	}
	msg := Printable(perr.Error(), 512)
	if s.clock.Since(since) < FinalPushLimit {
		s.event(ctx, v.ID, "sync", "the home's final push failed; trying again: "+msg)
		return false, deferErr("the home's final push failed; trying again: " + msg)
	}
	var back sql.NullString
	var system bool
	if err := s.st.ReadDB().QueryRowContext(wctx, `SELECT sync_return_state, sync_system FROM vms WHERE id = ?`, v.ID).
		Scan(&back, &system); err != nil {
		return false, err
	}
	to := StateStopped
	if back.Valid && State(back.String).Valid() {
		to = State(back.String)
	}
	attention := fmt.Sprintf("the terminate stopped: the home couldn't be pushed for %s, so nothing was lost; "+
		"fix the error and terminate again, or ask an admin to force it (%s)", FinalPushLimit, msg)
	switch {
	case system:
		// A system terminate can't be held off by a push that fails: the
		// server stops, keeping its changes and the lease.
		to = StateStopped
		attention = fmt.Sprintf("the system's terminate stopped the server instead: the home couldn't be pushed for %s, so it "+
			"keeps its changes and the write lease; start it so it pushes them, or ask an admin to force a terminate (%s)",
			FinalPushLimit, msg)
		if v.InstanceID != "" {
			if _, err := s.call(ctx, v, providers.Request{Mode: providers.ModeStop, InstanceID: v.InstanceID, Region: v.Region},
				""); err != nil {
				return false, err
			}
		}
	case to == StateFailed:
		attention = fmt.Sprintf("the terminate stopped: the home couldn't be pushed for %s; the failed server keeps its "+
			"changes and the write lease, and is cleaned up again (%s)", FinalPushLimit, msg)
	}
	return false, s.putBack(wctx, v, to, attention)
}

// putBack ends a terminate whose final push kept failing: the server
// goes to to, the state it was terminated from or, for a system
// terminate, stopped, with attention as its message, audited as
// vm.terminate_stopped. A stopped or failed server keeps its lease,
// unpushed, and a failed one's cleanup is queued again.
func (s *Service) putBack(ctx context.Context, v VM, to State, attention string) error {
	return s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		cur, err := get(ctx, tx, v.ID)
		if err != nil || cur.State != StateTerminating {
			return err
		}
		if cur, err = s.setStateTx(ctx, tx, cur, to, ""); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE vms SET sync_attention = ?, sync_error = ?, sync_return_state = NULL,
			sync_system = 0 WHERE id = ?`, attention, attention, v.ID); err != nil {
			return err
		}
		unpushed := to == StateStopped || to == StateFailed
		if _, err := tx.ExecContext(ctx, `UPDATE sync_homes SET final_since = NULL, unpushed = max(unpushed, ?)
			WHERE user_id = ? AND lease_vm_id = ?`, unpushed, v.OwnerID, v.ID); err != nil {
			return err
		}
		if to == StateFailed {
			if err := s.cleanupJobTx(ctx, tx, v.ID); err != nil {
				return err
			}
		}
		if err := s.rec.RecordTx(audit.WithActor(ctx, audit.System), tx, audit.Entry{Action: "vm.terminate_stopped",
			Target: target(cur), Details: map[string]any{"reason": "sync_push_failed", "state": string(to)}}); err != nil {
			return err
		}
		if err := s.eventTx(ctx, tx, v.ID, "sync", attention); err != nil {
			return err
		}
		return record(s.entry(ctx, cur, "vm.terminate_stopped", "terminate stopped: the home couldn't be pushed"))
	})
}
