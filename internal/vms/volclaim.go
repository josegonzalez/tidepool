package vms

import (
	"context"
	"database/sql"
	"errors"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
)

// Volumes of claimed warm pool servers (§7.5). A pool server has no
// owner and so no volumes; a claim picks the owner's home and the name's
// data volume in the create's transaction, as a create does, and the
// claim job has the provider make the new ones and attach them all to
// the running instance (volume-attach) before the agent's run mounts
// them. A provider that can't attach to a running instance answers
// unsupported: the claimed server then gets a new instance, made with
// its volumes in the create request, as a create would make it, and the
// pool server's instance is destroyed. Once a provider has answered so,
// creates of its templates don't claim from pools and the refill doesn't
// fill them (cantAttach, volcaps.go).
//
// Until the claim job has attached the volumes, the server's claim is
// pending (vms.claim_pending): its agent gets no bootstrap run, so the
// run it gets after the job names the volumes in its mounts step. A
// claimed server stopped before its claim job ran keeps the claim
// pending: its next start attaches the volumes to the stopped instance
// before starting it.

// attachClaimed makes the claimed server's new volumes and attaches each
// of its volumes to its instance. An error that is ErrUnsupported means
// the provider can't attach.
func (s *Service) attachClaimed(ctx context.Context, v VM) error {
	set, err := s.settings(ctx, versions{}, v)
	if err != nil {
		return err
	}
	ok, err := s.createVolumes(ctx, v, set)
	if err != nil || !ok {
		return err
	}
	vols, err := s.VMVolumes(ctx, v.ID)
	if err != nil {
		return err
	}
	for _, vol := range vols {
		if vol.ProviderVolumeID == "" {
			continue
		}
		req := providers.Request{Mode: providers.ModeVolumeAttach, Region: v.Region, InstanceID: v.InstanceID,
			Volume: &providers.Volume{ID: vol.ProviderVolumeID, Kind: vol.Kind, SizeBytes: vol.SizeBytes,
				MountPath: s.mountPath(ctx, v, vol.Kind, set)}}
		if _, err := s.callOn(ctx, v, volumeResource(vol.ID), req, "", nil); err != nil {
			if errors.Is(err, providers.ErrUnsupported) {
				if name, nerr := s.providerName(ctx, v); nerr == nil {
					s.learnVolumeMode(ctx, name, providers.ModeVolumeAttach, false)
				}
			}
			return err
		}
		s.event(ctx, v.ID, "volumes", "the "+volumeLabel(vol.Kind)+" is attached")
	}
	if len(vols) > 0 {
		if name, err := s.providerName(ctx, v); err == nil {
			s.learnVolumeMode(ctx, name, providers.ModeVolumeAttach, true)
		}
	}
	return nil
}

// vms.claim_pending: no claim waits, a claim waits for its volumes, or
// a job (the claim job or a start) is attaching them.
const (
	claimNone      = 0
	claimPending   = 1
	claimAttaching = 2
)

// errClaimBusy means another job is attaching the claimed server's
// volumes; the caller's job waits for it.
var errClaimBusy = jobs.Defer("waiting for another job to attach the claimed server's volumes")

// finishClaim attaches the volumes of a claimed server whose claim waits
// for them and ends the wait. It takes the claim first, so a claim job's
// retry and a start can't both attach, or both provision the server
// again; one that finds the claim taken answers errClaimBusy. A failure
// gives the claim back for a retry or the next start. It reports false
// when the provider can't attach and the server was provisioned again in
// place instead.
func (s *Service) finishClaim(ctx context.Context, v VM) (bool, error) {
	wctx := context.WithoutCancel(ctx)
	res, err := s.st.DB().ExecContext(wctx, `UPDATE vms SET claim_pending = ? WHERE id = ? AND claim_pending = ?`,
		claimAttaching, v.ID, claimPending)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var state int
		if err := s.st.DB().QueryRowContext(wctx, `SELECT claim_pending FROM vms WHERE id = ?`, v.ID).Scan(&state); err != nil {
			return false, err
		}
		if state == claimNone {
			return true, nil
		}
		return false, errClaimBusy
	}
	ok := true
	err = s.attachClaimed(ctx, v)
	switch {
	case errors.Is(err, providers.ErrUnsupported):
		ok, err = false, s.reprovision(ctx, v)
	case err == nil:
		err = s.claimAttached(ctx, v.ID)
	}
	// A claim neither attached nor provisioned again waits once more.
	if _, rerr := s.st.DB().ExecContext(wctx, `UPDATE vms SET claim_pending = ? WHERE id = ? AND claim_pending = ?`,
		claimPending, v.ID, claimAttaching); rerr != nil && err == nil {
		err = rerr
	}
	if err != nil {
		return false, err
	}
	return ok, nil
}

// recoverClaims gives back the claims a job was attaching when the
// control server stopped, for the claim job's retry or the next start.
func (s *Service) recoverClaims(ctx context.Context) error {
	_, err := s.st.DB().ExecContext(ctx, `UPDATE vms SET claim_pending = ? WHERE claim_pending = ?`, claimPending, claimAttaching)
	return err
}

// claimAttached ends the server's pending claim, so its agent's next
// plan read starts a run with its volumes.
func (s *Service) claimAttached(ctx context.Context, id string) error {
	_, err := s.st.DB().ExecContext(context.WithoutCancel(ctx), `UPDATE vms SET claim_pending = ? WHERE id = ?`, claimNone, id)
	return err
}

// reprovision gives a claimed server whose provider can't attach its
// volumes a new instance: it destroys the pool server's instance and
// moves the server back to provisioning with a create job, which makes
// the instance with the volumes in its request.
func (s *Service) reprovision(ctx context.Context, v VM) error {
	s.event(ctx, v.ID, "pool", "the provider can't attach volumes to a running server; making a new instance with them")
	if _, err := s.destroyAll(ctx, v, false); err != nil {
		return err
	}
	drop, unlock, err := s.holdState(ctx, v)
	if err != nil {
		return err
	}
	defer unlock()
	wctx := context.WithoutCancel(ctx)
	return s.feed.Tx(wctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		cur, err := get(wctx, tx, v.ID)
		if err != nil || cur.State != StateBootstrapping {
			return err
		}
		if err := drop(wctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(wctx, `UPDATE vms SET instance_id = NULL, addresses = NULL, claim_pending = 0 WHERE id = ?`, v.ID); err != nil {
			return err
		}
		if cur, err = s.setStateTx(wctx, tx, cur, StateProvisioning, ""); err != nil {
			return err
		}
		if err := record(s.entry(wctx, cur, "vm.provisioning", "provisioning  a new instance for its volumes")); err != nil {
			return err
		}
		opts := append([]jobs.EnqueueOption{jobs.ForVM(v.ID)}, s.retriesFor(wctx, cur)...)
		_, _, err = s.queue.EnqueueTx(wctx, tx, KindCreate, jobPayload{VMID: v.ID}, opts...)
		return err
	})
}
