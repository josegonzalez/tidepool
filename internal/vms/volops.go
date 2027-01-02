package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
)

// Changes users make to their data volumes (§7.9.4, §13.3): attaching
// one to another of the owner's stopped servers in the same provider and
// region, detaching it from its stopped server, and growing it. Each
// marks the volume attaching, detaching or resizing in a transaction
// that checks it may, calls the provider, and records the outcome; a
// provider that can't (the Docker example answers all three unsupported)
// leaves the volume as it was and answers ErrVolumeUnsupported. Each is
// audited. While a change is at the provider it holds what it changes:
// an attach sets attached_vm_id to its server as it begins, so no create
// or other attach takes the volume or the server, and a grow sets
// resize_bytes, which the storage quota counts, so concurrent grows and
// creates can't pass it together. A create that would reuse a volume
// being changed is refused (findVolumeTx). The outcome is recorded from
// a fresh read of the volume, so a terminate that released it during
// the call (releaseVolumesTx) isn't undone.

var (
	// ErrVolumeUnsupported means the provider can't make the change.
	ErrVolumeUnsupported = errors.New("vms: the provider can't do that to a volume")
	// ErrVolumeState means the volume's or the server's state doesn't
	// allow the change.
	ErrVolumeState = errors.New("vms: the volume's or server's state doesn't allow this")
)

// VolumeStateError is a change the volume's or server's state doesn't
// allow, saying why.
type VolumeStateError struct{ Problem string }

func (e *VolumeStateError) Error() string { return "vms: " + e.Problem }

// Unwrap makes it ErrVolumeState.
func (e *VolumeStateError) Unwrap() error { return ErrVolumeState }

// busy reports whether a change is at the provider for the volume.
func busy(state string) bool {
	return slices.Contains([]string{VolumeAttaching, VolumeDetaching, VolumeResizing, VolumeDeleting}, state)
}

// stable is the state a volume returns to after a change: attached while
// a server holds it.
func stable(v Volume) string {
	switch {
	case v.ProviderVolumeID == "":
		return VolumeCreating
	case v.AttachedVMID != "":
		return VolumeAttached
	}
	return VolumeAvailable
}

// begin marks the volume busy with state when check, run on the volume
// and in the same transaction, allows it, and returns the volume.
func (s *Service) begin(ctx context.Context, id, state string, check func(tx *sql.Tx, v Volume) error) (Volume, error) {
	var v Volume
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if v, err = getVolume(ctx, tx, id); err != nil {
			return err
		}
		if v.Kind != VolumeData {
			return &VolumeStateError{Problem: "only a data volume can be changed; a home stays with its user"}
		}
		if v.ProviderVolumeID == "" || busy(v.State) {
			return &VolumeStateError{Problem: "the volume is " + v.State + "; try again once it is done"}
		}
		if err := check(tx, v); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE volumes SET state = ?, updated_at = ? WHERE id = ?`, state, s.clock.Now().UTC(), id)
		return err
	})
	return v, err
}

// finish records a change's outcome: then, when the provider call
// succeeded, runs on a fresh read of the volume in the transaction that
// puts it back in a stable state; a failure runs undo, to give back what
// begin held, and is recorded as the volume's error.
func (s *Service) finish(ctx context.Context, v Volume, callErr error, undo func(tx *sql.Tx) error,
	then func(tx *sql.Tx, cur Volume) error) (Volume, error) {
	ctx = context.WithoutCancel(ctx)
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		now := s.clock.Now().UTC()
		if callErr != nil {
			if err := undo(tx); err != nil {
				return err
			}
			cur, err := getVolume(ctx, tx, v.ID)
			if err != nil {
				return err
			}
			msg := callErr.Error()
			if errors.Is(callErr, providers.ErrUnsupported) {
				msg = ""
			}
			_, err = tx.ExecContext(ctx, `UPDATE volumes SET state = ?, error = ?, updated_at = ? WHERE id = ?`,
				stable(cur), nullStr(msg), now, v.ID)
			return err
		}
		cur, err := getVolume(ctx, tx, v.ID)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE volumes SET error = NULL, updated_at = ? WHERE id = ?`, now, v.ID); err != nil {
			return err
		}
		return then(tx, cur)
	})
	if err != nil {
		return Volume{}, err
	}
	if errors.Is(callErr, providers.ErrUnsupported) {
		return Volume{}, ErrVolumeUnsupported
	}
	if callErr != nil {
		return Volume{}, callErr
	}
	return s.GetVolume(ctx, v.ID)
}

// volumeCall calls the provider for the volume, as the server vmv's
// provider; the provider names it in its errors.
func (s *Service) volumeCall(ctx context.Context, v Volume, req providers.Request) (providers.Response, error) {
	name, err := s.providerNameOf(ctx, v.ProviderID)
	if err != nil {
		return providers.Response{}, err
	}
	req.Region = v.Region
	resp, err := s.provs.Call(ctx, name, volumeResource(v.ID), req)
	if err == nil && req.Mode == providers.ModeVolumeDetach {
		// A terminate stops its instances first from now on (§7.4.5).
		s.learnVolumeMode(ctx, name, req.Mode, true)
	}
	return resp, err
}

// claimDoneTx refuses an attach to or detach from a claimed server whose
// volumes its next start attaches (volclaim.go): the claim would take the
// volume for one that is at no instance yet.
func claimDoneTx(ctx context.Context, tx *sql.Tx, t VM) error {
	var claim int
	if err := tx.QueryRowContext(ctx, `SELECT claim_pending FROM vms WHERE id = ?`, t.ID).Scan(&claim); err != nil {
		return err
	}
	if claim != claimNone {
		return &VolumeStateError{Problem: "the volumes of " + t.Name + " are attached when it starts; start it first"}
	}
	return nil
}

// AttachVolume attaches the data volume to the owner's server target,
// which must be stopped, in the volume's provider and region, and have
// no data volume (§7.9.4). Audited as volume.attach.
func (s *Service) AttachVolume(ctx context.Context, id, targetID string) (Volume, error) {
	var t VM
	v, err := s.begin(ctx, id, VolumeAttaching, func(tx *sql.Tx, v Volume) error {
		var err error
		if t, err = get(ctx, tx, targetID); err != nil {
			return err
		}
		switch {
		case t.OwnerID != v.OwnerID:
			return ErrNotFound
		case v.AttachedVMID != "":
			return &VolumeStateError{Problem: "the volume is attached to " + v.AttachedVMName + "; detach it first"}
		case t.ProviderID != v.ProviderID || t.Region != v.Region:
			return &VolumeStateError{Problem: "the server is in another provider or region than the volume"}
		case t.State != StateStopped || t.InstanceID == "":
			return &VolumeStateError{Problem: "the server must be stopped"}
		}
		if err := claimDoneTx(ctx, tx, t); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM volumes WHERE attached_vm_id = ? AND kind = 'data'`, t.ID).
			Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return &VolumeStateError{Problem: "the server has a data volume; detach it first"}
		}
		// The volume holds its server from here, and no longer expires.
		_, err = tx.ExecContext(ctx, `UPDATE volumes SET attached_vm_id = ?, `+noExpiry+` WHERE id = ?`, t.ID, v.ID)
		return err
	})
	if err != nil {
		return Volume{}, err
	}
	undo := func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE volumes SET attached_vm_id = NULL WHERE id = ? AND attached_vm_id = ?`, v.ID, t.ID)
		return err
	}
	set, err := s.settings(ctx, versions{}, t)
	if err != nil {
		return s.finish(ctx, v, err, undo, nil)
	}
	_, err = s.volumeCall(ctx, v, providers.Request{Mode: providers.ModeVolumeAttach, InstanceID: t.InstanceID,
		Volume: &providers.Volume{ID: v.ProviderVolumeID, Kind: v.Kind, SizeBytes: v.SizeBytes, MountPath: set.Data.MountPath}})
	return s.finish(ctx, v, err, undo, func(tx *sql.Tx, cur Volume) error {
		if _, err := tx.ExecContext(ctx, `UPDATE volumes SET state = ? WHERE id = ?`, stable(cur), v.ID); err != nil {
			return err
		}
		if cur.AttachedVMID != t.ID {
			// The server was terminated during the call, which released
			// the volume with its instance.
			return nil
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "volume.attach", Target: volumeTarget(v),
			Details: map[string]any{"vm": t.ID, "vm_name": t.Name, "reason": "user"}}); err != nil {
			return err
		}
		return s.eventTx(ctx, tx, t.ID, "volumes", "the data volume of "+v.VMName+" is attached; it is mounted when the server starts")
	})
}

// checkOff asks the provider whether the instance of the stopped server
// that the data volume is attached to is off: a stop may have returned
// before it was. What else keeps the volume from a detach is begin's to
// say.
func (s *Service) checkOff(ctx context.Context, id string) error {
	v, err := s.GetVolume(ctx, id)
	if err != nil || v.Kind != VolumeData || v.AttachedVMID == "" || busy(v.State) {
		return err
	}
	t, err := s.Get(ctx, v.AttachedVMID)
	if err != nil || t.State != StateStopped || t.InstanceID == "" {
		return err
	}
	name, err := s.providerName(ctx, t)
	if err != nil {
		return err
	}
	resp, err := s.provs.Call(ctx, name, resource(t), providers.Request{Mode: providers.ModeStatus, InstanceID: t.InstanceID, Region: t.Region})
	if err != nil {
		return err
	}
	var st providers.StatusResult
	_ = resp.Decode(&st)
	switch st.State {
	case providers.StateStopped:
		return nil
	case providers.StateGone:
		return &VolumeStateError{Problem: "the provider says the instance of " + t.Name + " is gone; terminate the server to free the volume"}
	}
	return &VolumeStateError{Problem: "the provider doesn't report " + t.Name + " as stopped yet; try again once it is off"}
}

// DetachVolume detaches the data volume from its server, which must be
// stopped, also for the provider (§7.9.4). Audited as volume.detach.
func (s *Service) DetachVolume(ctx context.Context, id string) (Volume, error) {
	if err := s.checkOff(ctx, id); err != nil {
		return Volume{}, err
	}
	var t VM
	// Its own mark: once a failure is recorded another detach may begin,
	// before this one returns. What it didn't set it doesn't remove.
	mark := new(byte)
	defer s.detaching.CompareAndDelete(id, mark)
	v, err := s.begin(ctx, id, VolumeDetaching, func(tx *sql.Tx, v Volume) error {
		if v.AttachedVMID == "" {
			return &VolumeStateError{Problem: "the volume isn't attached"}
		}
		var err error
		if t, err = get(ctx, tx, v.AttachedVMID); err != nil {
			return err
		}
		if t.State != StateStopped || t.InstanceID == "" {
			return &VolumeStateError{Problem: "the server " + t.Name + " must be stopped"}
		}
		if err := claimDoneTx(ctx, tx, t); err != nil {
			return err
		}
		s.detaching.Store(id, mark)
		return nil
	})
	if err != nil {
		return Volume{}, err
	}
	_, err = s.volumeCall(ctx, v, providers.Request{Mode: providers.ModeVolumeDetach, InstanceID: t.InstanceID,
		Volume: &providers.Volume{ID: v.ProviderVolumeID, Kind: v.Kind, SizeBytes: v.SizeBytes}})
	expiry := s.dataExpiry(ctx, t)
	return s.finish(ctx, v, err, noUndo, func(tx *sql.Tx, cur Volume) error {
		now := s.clock.Now().UTC()
		// Unattached, it expires the template's data.expiry from now
		// (§7.29).
		if _, err := tx.ExecContext(ctx, `UPDATE volumes SET state = 'available', attached_vm_id = NULL, last_detached_at = ?,
			delete_after = ?, expiry_warned = NULL, expiry_warned_at = NULL WHERE id = ?`, now, now.Add(expiry), v.ID); err != nil {
			return err
		}
		if cur.AttachedVMID != t.ID {
			// A terminate during the call released it already.
			return nil
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "volume.detach", Target: volumeTarget(v),
			Details: map[string]any{"vm": t.ID, "vm_name": t.Name, "reason": "user"}}); err != nil {
			return err
		}
		return s.eventTx(ctx, tx, t.ID, "volumes", "the data volume of "+v.VMName+" is detached and kept")
	})
}

// GrowVolume grows the data volume to size, larger than it is and at
// most MaxVolumeSize, within the owner's storage quota (§7.9.4, §7.21).
// Audited as volume.resize.
func (s *Service) GrowVolume(ctx context.Context, id string, size int64) (Volume, error) {
	v, err := s.begin(ctx, id, VolumeResizing, func(tx *sql.Tx, v Volume) error {
		if size <= v.SizeBytes || size > MaxVolumeSize {
			return &InvalidError{Field: "size", Problem: fmt.Sprintf("must be larger than %s and at most %s",
				config.FormatSize(v.SizeBytes), config.FormatSize(MaxVolumeSize))}
		}
		if s.quotas != nil {
			if err := s.quotas.CheckStorageTx(ctx, tx, v.OwnerID, size-v.SizeBytes); err != nil {
				return err
			}
		}
		// The new size counts against the quota from here.
		_, err := tx.ExecContext(ctx, `UPDATE volumes SET resize_bytes = ? WHERE id = ?`, size, v.ID)
		return err
	})
	if err != nil {
		return Volume{}, err
	}
	var instance string
	if v.AttachedVMID != "" {
		if t, err := s.Get(ctx, v.AttachedVMID); err == nil {
			instance = t.InstanceID
		}
	}
	resp, err := s.volumeCall(ctx, v, providers.Request{Mode: providers.ModeVolumeResize, InstanceID: instance,
		Volume: &providers.Volume{ID: v.ProviderVolumeID, Kind: v.Kind, SizeBytes: size}})
	undo := func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE volumes SET resize_bytes = NULL WHERE id = ?`, v.ID)
		return err
	}
	return s.finish(ctx, v, err, undo, func(tx *sql.Tx, cur Volume) error {
		now := s.clock.Now().UTC()
		if _, err := tx.ExecContext(ctx, `UPDATE volumes SET state = ?, size_bytes = ?, resize_bytes = NULL WHERE id = ?`,
			stable(cur), size, v.ID); err != nil {
			return err
		}
		if rate, ok := s.volumeRate(v, v.ProviderVolumeID, resp); ok && (!v.Cost.Known || rate != v.Cost.MonthlyCents) {
			if err := s.setVolumeRateTx(ctx, tx, v.ID, rate, now); err != nil {
				return err
			}
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "volume.resize", Target: volumeTarget(v),
			Details: map[string]any{"from": config.FormatSize(v.SizeBytes), "to": config.FormatSize(size)}})
	})
}

// noUndo is a change's undo when begin held nothing.
func noUndo(*sql.Tx) error { return nil }

// RecoverVolumes puts volumes a change left busy, as when Tidepool
// stopped during its provider call, back in a stable state with an
// error saying what to do. It runs at startup. Whether the provider made
// the change isn't asked: a grow keeps its old size, to be grown again,
// and a detach keeps the volume attached, to be detached again. An
// attach keeps the volume attached to its server, as the provider may
// have attached it; the error says to detach and attach it again if the
// server doesn't mount it.
func (s *Service) RecoverVolumes(ctx context.Context) error {
	_, err := s.st.DB().ExecContext(ctx, `UPDATE volumes SET state = CASE WHEN provider_volume_id IS NULL THEN 'creating'
		WHEN attached_vm_id IS NOT NULL THEN 'attached' ELSE 'available' END,
		error = CASE state WHEN 'attaching' THEN ? ELSE ? END, resize_bytes = NULL, updated_at = ?
		WHERE state IN ('attaching', 'detaching', 'resizing')`, ErrorAttachInterrupted, ErrorChangeInterrupted, s.clock.Now().UTC())
	return err
}

// The errors RecoverVolumes leaves on a volume.
const (
	ErrorAttachInterrupted = "the attach was interrupted; if the server doesn't mount the volume when it starts, detach it and attach it again"
	ErrorChangeInterrupted = "the change was interrupted; try it again"
)
