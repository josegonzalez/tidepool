package recording

import (
	"context"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// HostSettings reads the settings in effect of a registered host's
// profile for a user's session as login (hosts.Service.SessionSettings),
// and whether their access there comes from break-glass. It fails for a
// profile with problems and for a user who may not log in.
type HostSettings interface {
	SessionSettings(ctx context.Context, userID, id, login string) (s config.HostProfileSettings, glass bool, err error)
}

// LookupByKind is Options.Lookup for servers, which servers looks up, and
// registered hosts, whose sessions are recorded and kept as their
// profile's current version says (§7.35.2), or in full, with input that isn't
// typed at a terminal too, when the user's login depends on a break-glass
// grant (§7.35.7). A host has no owner. A
// policy this release doesn't know records everything, and access that
// can't be read refuses the session.
func LookupByKind(servers func(context.Context, gateway.Target) (TargetInfo, error),
	hosts HostSettings) func(context.Context, gateway.TapInfo) (TargetInfo, error) {
	return func(ctx context.Context, info gateway.TapInfo) (TargetInfo, error) {
		t := info.Target
		if t.Agent.Kind != pki.KindHost {
			return servers(ctx, t)
		}
		s, glass, err := hosts.SessionSettings(ctx, info.User.ID, t.Agent.ID, t.Login)
		if err != nil {
			return TargetInfo{}, err
		}
		policy := s.Recording
		switch policy {
		case PolicyOff, PolicyOutput, PolicyOutputInput:
		default:
			policy = PolicyOutputInput
		}
		return TargetInfo{Policy: policy, AllInput: glass, Retention: RetentionOf(s.RecordingRetention)}, nil
	}
}
