package vms

import (
	"context"

	"github.com/josegonzalez/tidepool/internal/jobs"
)

var (
	GenerateName = generateName
	NameTries    = nameTries
)

// SetAgentRead sets the hook AgentConnected runs between its read and its
// write transaction.
func (s *Service) SetAgentRead(fn func()) { s.agentRead = fn }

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
