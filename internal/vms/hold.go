package vms

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
)

// ErrProviderDegraded means a create was refused as its template's
// provider is degraded (§7.34.4), and the request didn't ask to queue it.
var ErrProviderDegraded = errors.New("vms: the template's provider is degraded")

const (
	// ProbeInterval is how often RunProbes probes each degraded provider
	// (§7.3.4).
	ProbeInterval = time.Minute
	// probeTimeout bounds one probe's call, past any provider's default
	// timeout.
	probeTimeout = 11 * time.Minute
)

// probes are the held create jobs released as a degraded provider's
// probe, by job id, with the provider's name and when each was released:
// a provider with no list mode and no instance to ask about is probed by
// the waiting create probed least recently. tried counts how many times
// each create was the probe, and when it last was.
type probes struct {
	mu    sync.Mutex
	m     map[string]probe
	tried map[string]tries
}

type probe struct {
	provider string
	at       time.Time
}

type tries struct {
	n    int
	last time.Time
}

// take reports whether the job is a probe, forgetting it, and how many
// times it has been the probe.
func (p *probes) take(id string) (bool, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.m[id]
	delete(p.m, id)
	return ok, p.tried[id].n
}

// last is when the job was last the probe; zero when it never was.
func (p *probes) last(id string) time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tried[id].last
}

// tracked returns the jobs whose tries are kept.
func (p *probes) tracked() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	ids := make([]string, 0, len(p.tried))
	for id := range p.tried {
		ids = append(ids, id)
	}
	return ids
}

// forget drops the job's tries.
func (p *probes) forget(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.tried, id)
}

// of returns the job released as the provider's probe, and when.
func (p *probes) of(name string) (string, time.Time, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, pr := range p.m {
		if pr.provider == name {
			return id, pr.at, true
		}
	}
	return "", time.Time{}, false
}

func (p *probes) add(id, name string, at time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m, p.tried = map[string]probe{}, map[string]tries{}
	}
	p.m[id] = probe{provider: name, at: at}
	t := p.tried[id]
	p.tried[id] = tries{n: t.n + 1, last: at}
}

type countedKey struct{}

// counted reports whether a probe's failed calls count against its
// create's attempts: it has been the probe retries.attempts times.
func counted(ctx context.Context) bool { v, _ := ctx.Value(countedKey{}).(bool); return v }

// hold reports whether the job must wait for its server's provider,
// which is degraded (§7.34.4), and returns the context its calls run
// with: a probe's, for the create released as the provider's probe.
func (s *Service) hold(ctx context.Context, v VM, job jobs.Job) (context.Context, error) {
	if ok, n := s.probes.take(job.ID); ok {
		ctx = providers.WithProbe(ctx)
		if job.MaxAttempts > 0 && n > job.MaxAttempts {
			// It has had its probe tries: it fails as any create does.
			ctx = context.WithValue(ctx, countedKey{}, true)
		}
		return ctx, nil
	}
	name, err := s.providerName(ctx, v)
	if err != nil || s.provs.Health(name) != providers.HealthDegraded {
		// A provider that is gone fails the job in its own way.
		return ctx, nil
	}
	return ctx, jobs.Hold(name)
}

// held says in the server's progress log, and audits as vm.wait, that
// the job waits for the provider name: once per hold, as a job held
// before is only rechecked.
func (s *Service) held(ctx context.Context, v VM, job jobs.Job, name string) {
	ctx = audit.WithActor(context.WithoutCancel(ctx), audit.System)
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.eventTx(ctx, tx, v.ID, "provider", "waiting for the provider "+name+" to recover before "+jobVerb(job.Kind)); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "vm.wait", Target: target(v),
			Details: map[string]any{"provider": name, "job_id": job.ID, "kind": job.Kind}})
	})
	if err != nil {
		s.log.Error("vms: recording a held job", "vm", v.ID, "error", err.Error())
	}
}

// providerDegraded reports whether the server's provider is degraded.
func (s *Service) providerDegraded(ctx context.Context, v VM) bool {
	name, err := s.providerName(ctx, v)
	return err == nil && s.provs.Health(name) == providers.HealthDegraded
}

// jobVerb is what a server job does, for the progress log.
func jobVerb(kind string) string {
	switch kind {
	case KindCreate:
		return "creating the server"
	case KindStart:
		return "starting the server"
	case KindStop:
		return "stopping the server"
	case KindTerminate:
		return "terminating the server"
	case KindCleanup:
		return "destroying the failed server's instance"
	}
	return "checking the server's instance"
}

// ProviderHealthChanged runs the jobs held for a provider that
// recovered, in the order they were made (§7.34.4). The server calls it
// from providers.Options.HealthChanged.
func (s *Service) ProviderHealthChanged(ctx context.Context, name string, h providers.Health) {
	if h != providers.HealthHealthy {
		return
	}
	n, err := s.queue.Release(ctx, name)
	if err != nil {
		s.log.Error("vms: releasing the jobs held for a recovered provider", "provider", name, "error", err.Error())
		return
	}
	if n > 0 {
		s.log.Info("vms: the provider recovered; running the jobs held for it", "provider", name, "jobs", n)
	}
}

// RunProbes probes each degraded provider every ProbeInterval until ctx
// ends (Probe), the only calls made to it while it is degraded.
// It first releases the jobs held for providers that aren't degraded,
// as when the server restarted, health being kept in memory, and does so
// again each time, for a job held just as its provider recovered.
func (s *Service) RunProbes(ctx context.Context) {
	t := s.clock.NewTicker(ProbeInterval)
	defer t.Stop()
	s.ReleaseRecovered(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C():
			for _, name := range s.provs.Degraded() {
				s.Probe(ctx, name)
			}
			s.ReleaseRecovered(ctx)
		}
	}
}

// ReleaseRecovered runs the jobs held for providers that aren't
// degraded.
func (s *Service) ReleaseRecovered(ctx context.Context) {
	names, err := s.queue.Holders(ctx)
	if err != nil {
		s.log.Error("vms: finding held jobs", "error", err.Error())
		return
	}
	for _, name := range names {
		if s.provs.Health(name) != providers.HealthDegraded {
			s.ProviderHealthChanged(ctx, name, providers.HealthHealthy)
		}
	}
}

// Probe makes one call to the degraded provider name to see whether it
// recovered (§7.3.4): list, when it supports it; else the status of an
// instance one of its servers records; else, when neither is possible,
// it releases the oldest create waiting for the provider to make its
// call as the probe. A success makes the provider healthy, which
// releases the jobs held for it.
func (s *Service) Probe(ctx context.Context, name string) {
	pctx, cancel := context.WithTimeout(providers.WithProbe(ctx), probeTimeout)
	defer cancel()
	if !s.provs.Unsupported(name, providers.ModeList) {
		_, err := s.provs.Call(pctx, name, "", providers.Request{Mode: providers.ModeList,
			Labels: map[string]string{LabelInstallation: s.installation}})
		if !errors.Is(err, providers.ErrUnsupported) {
			s.probed(name, "list", err)
			return
		}
	}
	id, err := s.provs.ID(ctx, name)
	if err != nil {
		return
	}
	var vmID, instance, region string
	err = s.st.ReadDB().QueryRowContext(ctx, `SELECT id, instance_id, region FROM vms WHERE provider_id = ?
		AND coalesce(instance_id, '') != '' AND state != 'terminated' ORDER BY seq LIMIT 1`, id).Scan(&vmID, &instance, &region)
	if err == nil {
		_, err = s.provs.Call(pctx, name, "vm:"+vmID, providers.Request{Mode: providers.ModeStatus, InstanceID: instance, Region: region})
		s.probed(name, "status", err)
		return
	}
	now := s.clock.Now().UTC()
	if id, at, ok := s.probes.of(name); ok {
		// A probe that never reached its handler, as when it was
		// cancelled or its kind had no room, is dropped after a while.
		j, err := s.queue.Get(ctx, id)
		if err == nil && j.State == jobs.StatePending && now.Sub(at) < 2*ProbeInterval {
			return
		}
		s.probes.take(id)
	}
	s.forgetProbes(ctx)
	held, err := s.queue.Held(ctx, name)
	if err != nil {
		s.log.Error("vms: finding a create to probe a provider with", "provider", name, "error", err.Error())
		return
	}
	// The create probed least recently goes first, so one whose call
	// always fails doesn't keep the others from being tried.
	held = slices.DeleteFunc(held, func(j jobs.Job) bool { return j.Kind != KindCreate })
	slices.SortStableFunc(held, func(a, b jobs.Job) int { return s.probes.last(a.ID).Compare(s.probes.last(b.ID)) })
	for _, j := range held {
		if ok, err := s.queue.Wake(ctx, j.ID); err != nil || !ok {
			continue
		}
		// Should a worker take it before it is marked, it is held again
		// and the stale mark is dropped by the next probe.
		s.probes.add(j.ID, name, now)
		s.log.Info("vms: probing a degraded provider with a waiting create", "provider", name, "vm", j.VMID)
		s.probing(ctx, j, name)
		return
	}
}

// forgetProbes drops the tries of creates that no longer wait.
func (s *Service) forgetProbes(ctx context.Context) {
	for _, id := range s.probes.tracked() {
		j, err := s.queue.Get(ctx, id)
		if err == nil && (j.State == jobs.StatePending || j.State == jobs.StateRunning) {
			continue
		}
		s.probes.forget(id)
	}
}

// probing audits the create released as the provider's probe as
// vm.probe.
func (s *Service) probing(ctx context.Context, j jobs.Job, name string) {
	ctx = audit.WithActor(ctx, audit.System)
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		v, err := get(ctx, tx, j.VMID)
		if err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "vm.probe", Target: target(v),
			Details: map[string]any{"provider": name, "job_id": j.ID}})
	})
	if err != nil {
		s.log.Error("vms: auditing a probe", "vm", j.VMID, "error", err.Error())
	}
}

// probed logs a probe's outcome.
func (s *Service) probed(name, mode string, err error) {
	if err != nil {
		s.log.Info("vms: a degraded provider's probe failed", "provider", name, "mode", mode, "error", err.Error())
	}
}
