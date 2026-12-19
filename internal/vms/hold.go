package vms

import (
	"context"
	"errors"
	"sync"
	"time"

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
// probe, by job id, with the provider's name: a provider with no list
// mode and no instance to ask about is probed by its oldest waiting
// create.
type probes struct {
	mu sync.Mutex
	m  map[string]string
}

// take reports whether the job is a probe, forgetting it.
func (p *probes) take(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.m[id]
	delete(p.m, id)
	return ok
}

// waiting reports whether a probe of the provider is out.
func (p *probes) waiting(name string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, n := range p.m {
		if n == name {
			return true
		}
	}
	return false
}

func (p *probes) add(id, name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[string]string{}
	}
	p.m[id] = name
}

// hold reports whether the job must wait for its server's provider,
// which is degraded (§7.34.4), and returns the context its calls run
// with: a probe's, for the create released as the provider's probe. A
// job held for the first time says so in the server's progress log.
func (s *Service) hold(ctx context.Context, v VM, job jobs.Job) (context.Context, error) {
	if s.probes.take(job.ID) {
		return providers.WithProbe(ctx), nil
	}
	name, err := s.providerName(ctx, v)
	if err != nil || s.provs.Health(name) != providers.HealthDegraded {
		// A provider that is gone fails the job in its own way.
		return ctx, nil
	}
	return ctx, s.holdFor(ctx, v.ID, job, name)
}

// holdFor returns the job's Hold for the provider name, saying so in the
// server's progress log the first time.
func (s *Service) holdFor(ctx context.Context, id string, job jobs.Job, name string) error {
	if job.HeldBy == "" {
		s.event(ctx, id, "provider", "waiting for the provider "+name+" to recover before "+jobVerb(job.Kind))
	}
	return jobs.Hold(name)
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
func (s *Service) RunProbes(ctx context.Context) {
	t := s.clock.NewTicker(ProbeInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C():
			for _, name := range s.provs.Degraded() {
				s.Probe(ctx, name)
			}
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
	if s.probes.waiting(name) {
		return
	}
	held, err := s.queue.Held(ctx, name)
	if err != nil {
		s.log.Error("vms: finding a create to probe a provider with", "provider", name, "error", err.Error())
		return
	}
	for _, j := range held {
		if j.Kind != KindCreate {
			continue
		}
		s.probes.add(j.ID, name)
		if ok, err := s.queue.Wake(ctx, j.ID); err != nil || !ok {
			s.probes.take(j.ID)
			continue
		}
		s.log.Info("vms: probing a degraded provider with a waiting create", "provider", name, "vm", j.VMID)
		return
	}
}

// probed logs a probe's outcome.
func (s *Service) probed(name, mode string, err error) {
	if err != nil {
		s.log.Info("vms: a degraded provider's probe failed", "provider", name, "mode", mode, "error", err.Error())
	}
}
