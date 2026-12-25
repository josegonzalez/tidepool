package recording

import (
	"context"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// HostSettings reads the settings in effect of a registered host's
// profile (hosts.Service.Settings), and fails for a profile with problems.
type HostSettings interface {
	Settings(ctx context.Context, id string) (config.HostProfileSettings, error)
}

// LookupByKind is Options.Lookup for servers, which servers looks up, and
// registered hosts, whose sessions are recorded and kept as their
// profile's current version says (§7.35.2). A host has no owner. A policy
// this release doesn't know records everything, and a profile that can't
// be read refuses the session.
func LookupByKind(servers func(context.Context, gateway.Target) (TargetInfo, error),
	hosts HostSettings) func(context.Context, gateway.Target) (TargetInfo, error) {
	return func(ctx context.Context, t gateway.Target) (TargetInfo, error) {
		if t.Agent.Kind != pki.KindHost {
			return servers(ctx, t)
		}
		s, err := hosts.Settings(ctx, t.Agent.ID)
		if err != nil {
			return TargetInfo{}, err
		}
		policy := s.Recording
		switch policy {
		case PolicyOff, PolicyOutput, PolicyOutputInput:
		default:
			policy = PolicyOutputInput
		}
		return TargetInfo{Policy: policy, Retention: RetentionOf(s.RecordingRetention)}, nil
	}
}
