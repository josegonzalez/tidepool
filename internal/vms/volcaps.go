package vms

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
)

// What a provider can do with volumes (§7.9.3, §7.5), learned from its
// answers and kept in provider_volume_modes so it outlives a restart: a
// provider that answered volume-create unsupported has no volumes, and
// one that answered volume-attach unsupported can't attach a volume to a
// running server. One that answered volume-detach unsupported needs no
// stop before a terminate (§7.4.5), which asks for the provider's list of
// modes too (listedMode). An unsupported answer is believed for
// volumeModeTTL, then asked again, so a provider changed to support the
// mode is noticed.

// volumeModeTTL is how long a mode a provider answered unsupported is
// believed before it is asked again.
const volumeModeTTL = 24 * time.Hour

// modeKnowledge is what is known about a provider's volume mode.
type modeKnowledge int

const (
	// modeUnknown is a mode the provider hasn't answered, or answered
	// unsupported longer than volumeModeTTL ago: the next call asks.
	modeUnknown modeKnowledge = iota
	// modeSupported is a mode the provider last answered.
	modeSupported
	// modeUnsupported is a mode the provider answered unsupported within
	// volumeModeTTL.
	modeUnsupported
)

// volumeMode returns what is known about the named provider's mode.
func (s *Service) volumeMode(ctx context.Context, q querier, provider string, mode providers.Mode) (modeKnowledge, error) {
	rows, err := q.QueryContext(ctx, `SELECT supported, learned_at FROM provider_volume_modes WHERE provider = ? AND mode = ?`,
		strings.ToLower(provider), string(mode))
	if err != nil {
		return modeUnknown, err
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		return modeUnknown, rows.Err()
	}
	var supported bool
	var at time.Time
	if err := rows.Scan(&supported, &at); err != nil {
		return modeUnknown, err
	}
	switch {
	case supported:
		return modeSupported, nil
	case s.clock.Now().Sub(at) >= volumeModeTTL:
		return modeUnknown, nil
	}
	return modeUnsupported, nil
}

// learnVolumeMode records the named provider's answer to the mode.
func (s *Service) learnVolumeMode(ctx context.Context, provider string, mode providers.Mode, supported bool) {
	_, err := s.st.DB().ExecContext(context.WithoutCancel(ctx), `INSERT INTO provider_volume_modes (provider, mode, supported, learned_at)
		VALUES (?, ?, ?, ?) ON CONFLICT (provider, mode) DO UPDATE SET supported = excluded.supported, learned_at = excluded.learned_at`,
		strings.ToLower(provider), string(mode), supported, s.clock.Now().UTC())
	if err != nil {
		s.log.Error("vms: recording a provider's volume mode", "provider", provider, "mode", string(mode), "error", err.Error())
	}
}

// modesTimeout is how long a provider has to list its modes, whatever its
// own timeout: a terminate goes on without the list then.
const modesTimeout = time.Minute

// errModesTimeout is a modes call that ran past modesTimeout.
var errModesTimeout = errors.New("vms: the provider didn't list its modes in time")

// listedMode asks the server's provider for the modes it supports
// (§7.3.1) and returns whether mode is one of them, or modeUnknown when it
// doesn't say: it has no modes, or the call failed or took too long, as
// the progress log then says. The answer isn't kept, so a changed provider
// is noticed at once. An error is the end of the job's context, or a hold.
func (s *Service) listedMode(ctx context.Context, v VM, mode providers.Mode) (modeKnowledge, error) {
	mctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	defer s.clock.AfterFunc(modesTimeout, func() { cancel(errModesTimeout) }).Stop()
	resp, err := s.callOn(mctx, v, "", providers.Request{Mode: providers.ModeModes}, "", nil)
	if _, held := jobs.IsHold(err); held || (err != nil && ctx.Err() != nil) {
		return modeUnknown, err
	}
	if errors.Is(context.Cause(mctx), errModesTimeout) {
		// A script that is stopped may still answer: that isn't used.
		s.event(ctx, v.ID, "volumes", "the provider didn't list its modes within "+modesTimeout.String()+"; going on without")
		return modeUnknown, nil
	}
	if err != nil {
		return modeUnknown, nil
	}
	var res providers.ModesResult
	// The Service checked the result's shape.
	_ = resp.Decode(&res)
	if slices.Contains(res.Modes, mode) {
		return modeSupported, nil
	}
	return modeUnsupported, nil
}

// cantAttach reports whether the named provider has volumes but answered
// volume-attach unsupported within volumeModeTTL, so a pool server can't
// get a user's volumes.
func (s *Service) cantAttach(ctx context.Context, q querier, provider string) (bool, error) {
	attach, err := s.volumeMode(ctx, q, provider, providers.ModeVolumeAttach)
	if err != nil || attach != modeUnsupported {
		return false, err
	}
	create, err := s.volumeMode(ctx, q, provider, providers.ModeVolumeCreate)
	return create != modeUnsupported, err
}
