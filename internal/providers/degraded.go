package providers

import (
	"context"
	"errors"
	"sort"
	"strings"
)

// ErrDegraded means the call wasn't made, as its provider is degraded
// (§7.34.4): only a probe (WithProbe) calls a degraded provider. Its
// error is a *DegradedError naming the provider.
var ErrDegraded = errors.New("providers: the provider is degraded")

// DegradedError is a call refused as its provider is degraded.
type DegradedError struct{ Provider string }

func (e *DegradedError) Error() string { return "the provider " + e.Provider + " is degraded" }

// Is makes a DegradedError match ErrDegraded.
func (e *DegradedError) Is(target error) bool { return target == ErrDegraded }

type probeKey struct{}

// WithProbe marks calls made with ctx as probes of a degraded provider's
// health: they are made, and their outcome counts, while it is degraded.
func WithProbe(ctx context.Context) context.Context { return context.WithValue(ctx, probeKey{}, true) }

// IsProbe reports whether calls made with ctx are probes (WithProbe).
func IsProbe(ctx context.Context) bool { v, _ := ctx.Value(probeKey{}).(bool); return v }

// Degraded returns the names of the degraded providers, sorted.
func (s *Service) Degraded() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, e := range s.health {
		if e.degraded {
			out = append(out, e.name)
		}
	}
	sort.Strings(out)
	return out
}

// Unsupported reports whether the named provider answered that it
// doesn't support mode.
func (s *Service) Unsupported(name string, mode Mode) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.health[strings.ToLower(name)]
	return e != nil && e.unsupported[mode]
}
