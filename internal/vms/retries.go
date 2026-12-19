package vms

import (
	"context"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobs"
)

// retryOptions are a server job's retries as its template's retries set
// them (§7.34.1): the attempts, counting the first, at most
// config.MaxRetryAttempts, and the wait before the first retry, doubling
// after each. A setting left out keeps the queue's default. A job that
// retries until it succeeds, as terminate, adds jobs.RetryForever after
// these, which wins over the attempts.
func retryOptions(set config.TemplateSettings) []jobs.EnqueueOption {
	var opts []jobs.EnqueueOption
	if n := set.Retries.Attempts; n > 0 {
		opts = append(opts, jobs.MaxAttempts(min(n, config.MaxRetryAttempts)))
	}
	if d := set.Retries.InitialBackoff.Std(); d > 0 {
		opts = append(opts, jobs.InitialBackoff(d))
	}
	return opts
}

// retriesFor are the retryOptions of the server's template version; the
// queue's defaults when it can't be read, as a create whose version is
// gone fails at once anyway.
func (s *Service) retriesFor(ctx context.Context, v VM) []jobs.EnqueueOption {
	set, err := s.settings(ctx, versions{}, v)
	if err != nil {
		return nil
	}
	return retryOptions(set)
}
