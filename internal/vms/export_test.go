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
