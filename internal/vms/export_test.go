package vms

import (
	"context"
	"database/sql"
	"time"

	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
)

var (
	GenerateName = generateName
	NameTries    = nameTries
)

// SetSecretsRandom sets what puts scheduled secrets refreshes off.
func (s *Service) SetSecretsRandom(fn func() float64) { s.secretsRandom = fn }

// SetMaxSyncObjects sets the most objects a sync home may hold, so a
// test can pass it without storing 200,000.
func (s *Service) SetMaxSyncObjects(n int) { s.syncObjects = n }

// SetAgentRead sets the hook AgentConnected runs between its read and its
// write transaction.
func (s *Service) SetAgentRead(fn func()) { s.agentRead = fn }

// CallMarked has asked called as the provider call that makes the row of
// table, if the row may be asked for.
func (s *Service) CallMarked(ctx context.Context, table, id string, asked func()) error {
	_, err := s.callMarked(ctx, table, id, func(mark func(context.Context) error) (providers.Response, error) {
		if err := mark(ctx); err != nil {
			return providers.Response{}, err
		}
		asked()
		return providers.Response{}, nil
	})
	return err
}

// SweepLogged runs the sweep as startup and the queue's expiry do.
func (s *Service) SweepLogged(ctx context.Context) { s.sweepLogged(ctx) }

// RunCreate runs the create handler on v as the job read it.
func (s *Service) RunCreate(ctx context.Context, v VM, job jobs.Job) error {
	return s.runCreate(ctx, v, job)
}

// TimerAction runs the action of the server's timer that reason names,
// with the settings of the server's template version.
func (s *Service) TimerAction(ctx context.Context, v VM, reason string) (bool, error) {
	set, err := s.settings(ctx, versions{}, v)
	if err != nil {
		return false, err
	}
	return s.timerAction(ctx, v.ID, set, reason)
}

// SetRefresh sets the function the claim job tells an agent to read its
// plan with.
func (s *Service) SetRefresh(fn func(ctx context.Context, vmID string) error) { s.refresh = fn }

// TakeScheduled takes the scheduled snapshot of the volume with the id,
// as the schedule would once it had read it.
func (s *Service) TakeScheduled(ctx context.Context, volumeID string, keep int) (bool, error) {
	return s.takeScheduled(ctx, scheduled{vol: Volume{ID: volumeID}}, keep, s.clock.Now().UTC())
}

// ExpireAsRead runs the expiry of the volume as CheckExpiry would had it
// read the volume expiring at deleteAfter, its last warning sent at
// warnedAt.
func (s *Service) ExpireAsRead(ctx context.Context, vol Volume, deleteAfter, warnedAt time.Time) (bool, error) {
	vol.DeleteAfter = deleteAfter
	last := ExpiryWarnings[len(ExpiryWarnings)-1]
	return s.expire(ctx, expiring{vol: vol, warned: sql.NullInt64{Int64: int64(last / time.Second), Valid: true},
		warnedAt: sql.NullTime{Time: warnedAt, Valid: true}}, s.clock.Now().UTC())
}

// SetHomeCredentials replaces how the Service reads owners' home
// credentials.
func (s *Service) SetHomeCredentials(fn HomeCredentials) { s.homeCreds = fn }

// PresignCopyOp presigns a snapshot_copy reader's op on the owner's
// snapshot, as PresignSync does for a pinned reader.
func (s *Service) PresignCopyOp(ownerID, snapID string, op homesync.Op) (homesync.Signed, error) {
	c, err := s.objClient()
	if err != nil {
		return homesync.Signed{}, err
	}
	return s.presignCopyOp(c, ownerID, snapID, op)
}

// LockPool takes the user's snapshot pool, as the sync snapshot jobs do.
func (s *Service) LockPool(ctx context.Context, userID string) (func(), error) {
	return s.lockPool(ctx, userID)
}
