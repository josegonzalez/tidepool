package reconcile

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// ErrNotStuck means the job isn't a stuck cleanup.
var ErrNotStuck = errors.New("reconcile: the job isn't a stuck cleanup")

// StuckJob is a cleanup job that keeps failing (§7.34.2): one that retries
// until it succeeds and has failed jobs.StuckAfter attempts in a row, or
// failed for good.
type StuckJob struct {
	Job jobs.Job
	// VM is the server the job is for, when it is for one that exists.
	VM *vms.VM
	// InstanceID and ProviderName are what a reconcile.destroy job
	// destroys.
	InstanceID   string
	ProviderName string
}

// StuckJobs returns the stuck cleanup jobs, oldest first, with their
// servers.
func (s *Service) StuckJobs(ctx context.Context) ([]StuckJob, error) {
	list, err := s.queue.Stuck(ctx)
	if err != nil {
		return nil, err
	}
	names, err := s.providerNames(ctx)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for _, j := range list {
		if j.VMID != "" {
			ids = append(ids, j.VMID)
		}
	}
	servers, err := s.vms.List(ctx, vms.Filter{IDs: ids, Terminated: true, Pool: vms.PoolInclude})
	if err != nil {
		return nil, err
	}
	byID := map[string]vms.VM{}
	for _, v := range servers {
		byID[v.ID] = v
	}
	out := make([]StuckJob, len(list))
	for i, j := range list {
		out[i].Job = j
		if v, ok := byID[j.VMID]; ok {
			out[i].VM = &v
		}
		if j.Kind == KindDestroy {
			var p destroyPayload
			// The queue stores what Destroy marshaled.
			_ = json.Unmarshal(j.Payload, &p)
			out[i].InstanceID, out[i].ProviderName = p.InstanceID, names[p.ProviderID]
		}
	}
	return out, nil
}

// PoolProblems returns whether the pool budget is spent while a pool is
// on, and the pools that can't fill (§7.5).
func (s *Service) PoolProblems(ctx context.Context) (bool, []vms.PoolInfo, error) {
	return s.vms.PoolProblems(ctx)
}

// FailingSecrets returns the running servers whose scheduled secrets
// refreshes keep failing (§7.19.2).
func (s *Service) FailingSecrets(ctx context.Context) ([]vms.VM, error) {
	return s.vms.FailingSecrets(ctx)
}

// HeldServers returns the stopped servers held by unpushed sync home
// changes whose system terminate was skipped (§7.9.5).
func (s *Service) HeldServers(ctx context.Context) ([]vms.HeldServer, error) {
	return s.vms.HeldServers(ctx)
}

// DegradedProviders returns the names of the degraded providers
// (§7.3.4), whose jobs wait for them to recover.
func (s *Service) DegradedProviders() []string { return s.provs.Degraded() }

// RetryStuck runs a stuck cleanup job again at once (jobs.RetryNow).
// Audited as job.retry.
func (s *Service) RetryStuck(ctx context.Context, id string) error {
	err := s.queue.RetryNow(ctx, id)
	switch {
	case errors.Is(err, jobs.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, jobs.ErrNotStuck), errors.Is(err, jobs.ErrDuplicate):
		return ErrNotStuck
	case err != nil:
		return err
	}
	job, err := s.queue.Get(ctx, id)
	if err != nil {
		return err
	}
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "job.retry", Target: audit.Target{Type: "job", ID: id, Name: job.Kind},
			Details: map[string]any{"kind": job.Kind, "vm_id": job.VMID, "attempts": job.Attempts}})
	})
}
