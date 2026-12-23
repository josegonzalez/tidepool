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
// audited.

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
		if v.ProviderVolumeID == "" || slices.Contains([]string{VolumeAttaching, VolumeDetaching, VolumeResizing}, v.State) {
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
// succeeded, runs in the transaction that puts the volume back in a
// stable state; a failure is recorded as the volume's error.
func (s *Service) finish(ctx context.Context, v Volume, callErr error, then func(tx *sql.Tx) error) (Volume, error) {
	ctx = context.WithoutCancel(ctx)
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		now := s.clock.Now().UTC()
		if callErr != nil {
			msg := callErr.Error()
			if errors.Is(callErr, providers.ErrUnsupported) {
				msg = ""
			}
			_, err := tx.ExecContext(ctx, `UPDATE volumes SET state = ?, error = ?, updated_at = ? WHERE id = ?`,
				stable(v), nullStr(msg), now, v.ID)
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE volumes SET error = NULL, updated_at = ? WHERE id = ?`, now, v.ID); err != nil {
			return err
		}
		return then(tx)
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
	in, err := s.provs.Get(ctx, v.ProviderID)
	if err != nil {
		return providers.Response{}, fmt.Errorf("vms: the volume's provider %s doesn't exist", v.ProviderID)
	}
	req.Region = v.Region
	return s.provs.Call(ctx, in.Name, volumeResource(v.ID), req)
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
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM volumes WHERE attached_vm_id = ? AND kind = 'data'`, t.ID).
			Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return &VolumeStateError{Problem: "the server has a data volume; detach it first"}
		}
		return nil
	})
	if err != nil {
		return Volume{}, err
	}
	set, err := s.settings(ctx, versions{}, t)
	if err != nil {
		return s.finish(ctx, v, err, nil)
	}
	_, err = s.volumeCall(ctx, v, providers.Request{Mode: providers.ModeVolumeAttach, InstanceID: t.InstanceID,
		Volume: &providers.Volume{ID: v.ProviderVolumeID, Kind: v.Kind, SizeBytes: v.SizeBytes, MountPath: set.Data.MountPath}})
	return s.finish(ctx, v, err, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE volumes SET state = 'attached', attached_vm_id = ? WHERE id = ?`, t.ID, v.ID); err != nil {
			return err
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "volume.attach", Target: volumeTarget(v),
			Details: map[string]any{"vm": t.ID, "vm_name": t.Name, "reason": "user"}}); err != nil {
			return err
		}
		return s.eventTx(ctx, tx, t.ID, "volumes", "the data volume of "+v.VMName+" is attached; it is mounted when the server starts")
	})
}

// DetachVolume detaches the data volume from its server, which must be
// stopped (§7.9.4). Audited as volume.detach.
func (s *Service) DetachVolume(ctx context.Context, id string) (Volume, error) {
	var t VM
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
		return nil
	})
	if err != nil {
		return Volume{}, err
	}
	_, err = s.volumeCall(ctx, v, providers.Request{Mode: providers.ModeVolumeDetach, InstanceID: t.InstanceID,
		Volume: &providers.Volume{ID: v.ProviderVolumeID, Kind: v.Kind, SizeBytes: v.SizeBytes}})
	return s.finish(ctx, v, err, func(tx *sql.Tx) error {
		now := s.clock.Now().UTC()
		if _, err := tx.ExecContext(ctx, `UPDATE volumes SET state = 'available', attached_vm_id = NULL, last_detached_at = ?
			WHERE id = ?`, now, v.ID); err != nil {
			return err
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
			return s.quotas.CheckStorageTx(ctx, tx, v.OwnerID, size-v.SizeBytes)
		}
		return nil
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
	return s.finish(ctx, v, err, func(tx *sql.Tx) error {
		now := s.clock.Now().UTC()
		if _, err := tx.ExecContext(ctx, `UPDATE volumes SET state = ?, size_bytes = ? WHERE id = ?`, stable(v), size, v.ID); err != nil {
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

// RecoverVolumes puts volumes a change left busy, as when the server
// stopped during its provider call, back in their stable state, with an
// error saying to try again. It runs at startup.
func (s *Service) RecoverVolumes(ctx context.Context) error {
	_, err := s.st.DB().ExecContext(ctx, `UPDATE volumes SET state = CASE WHEN provider_volume_id IS NULL THEN 'creating'
		WHEN attached_vm_id IS NOT NULL THEN 'attached' ELSE 'available' END,
		error = 'the change was interrupted; try it again', updated_at = ?
		WHERE state IN ('attaching', 'detaching', 'resizing')`, s.clock.Now().UTC())
	return err
}
