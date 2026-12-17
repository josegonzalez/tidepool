// Package jobs is Tidepool's durable job queue (PRD §9, §7.34): background
// work such as provisioning, cleanup, archive and indexing, kept in the
// jobs table so it survives a restart.
//
// # Using the queue
//
// A Queue is made with New from a store and Options, and its zero Options
// take the PRD's defaults. Packages register a Handler for each kind of job
// they own before Run starts:
//
//	q := jobs.New(st, jobs.Options{})
//	q.Register("vm.provision", func(ctx context.Context, job jobs.Job) error {
//		var p provisionPayload
//		if err := job.Decode(&p); err != nil {
//			return jobs.Permanent(err)
//		}
//		return provision(ctx, p)
//	}, jobs.AttemptTimeout(10*time.Minute), jobs.Concurrency(2))
//	go q.Run(ctx)
//
// Register takes the kind's attempt timeout (AttemptTimeout, 30 minutes by
// default), after which the attempt's context is cancelled and it counts as
// failed, and an optional cap on how many of the kind run at once
// (Concurrency), so one kind can't take every worker.
//
// Enqueue adds a job: a kind, a payload marshaled to JSON, and options for
// when it runs (RunAt), a dedupe key (DedupeKey), the server it is for
// (ForVM) and its attempt limit (MaxAttempts, RetryForever). EnqueueTx does
// the same inside the caller's write transaction, so a job is added only
// when the rows it works on are committed. Enqueue logs a warning when no
// handler in this process runs the kind. Get reads a job and Cancel stops
// one. Retry runs a failed job again and Dismiss marks it handled.
//
// # Payloads and errors
//
// A payload holds ids, at most MaxPayloadSize (64 KiB) of JSON; the handler
// looks up what they refer to, and any secret, when it runs. Payloads are
// stored in the database in the clear.
//
// The error a job stores is shown to users, in the UI, the API and
// notices. A handler's error is stored only when marked with Safe, cut to
// 4 KiB; otherwise the job stores a generic message, and the full error
// goes to the server log. A panic is stored as "handler panicked", with the
// panic value in the log. A Safe message must hold no secrets.
//
// # States
//
// A job is pending until a worker claims it, then running. A handler that
// returns nil makes it succeeded. A handler that returns an error makes it
// pending again with a later run time, until its attempts run out, when it
// is failed with the last error. An error wrapped with Permanent fails the
// job at once. A handler that panics counts as one that returned an error.
// Cancel makes a pending or running job cancelled, and cancels the context
// of a running handler. Succeeded, failed and cancelled are final.
//
// # Retries
//
// A job gets Options.MaxAttempts attempts by default (5), counting the
// first; MaxAttempts on Enqueue changes that for one job, and RetryForever
// retries it until it succeeds, as cleanup jobs do (§7.34.2). Retry n waits
// Options.InitialBackoff (15 seconds) doubled n-1 times, at most
// Options.MaxBackoff (15 minutes).
//
// # Dedupe
//
// While a job with a kind and dedupe key is pending or running, Enqueue of
// the same kind and key adds nothing, returns that job and reports it was
// deduplicated. Once it is final, the key is free again. Build keys from
// server-side ids scoped to their owner, never from user input alone.
//
// # Workers, leases and restarts
//
// Run claims due jobs of the registered kinds, up to Options.Workers at
// once, and runs each handler on its own goroutine. Claiming happens in a
// write transaction on the store's single writer, so two queues on one
// database, in one process or two, never claim the same job. A claim takes
// a lease of Options.Lease (1 minute) that the worker renews every third of
// it while the handler runs. When a process stops without finishing its
// jobs, their leases expire and any queue claims them again; the attempt
// that was cut short counts, and Job.LeaseExpiries counts such attempts in
// a row. A job whose lease expires on its last attempt is failed, and a
// job that retries forever goes back to pending after its backoff instead
// of running at once.
//
// A worker that loses its lease, because another queue took the job or it
// was cancelled, has its handler's context cancelled, and its result is
// dropped. So does a worker whose renewals keep failing once less than a
// renewal interval of its lease is left, so a job never runs in two
// places. Renewals and result writes time out after a sixth of the lease,
// and a result write that fails is tried twice more, a second apart; if it
// still fails, the job runs again once its lease expires. Handlers must
// therefore be safe to run more than once for one job.
//
// Run waits for the earliest due job or lease expiry, and wakes early when
// a job is enqueued or a handler finishes. It also checks the table every
// Options.PollInterval (1 minute), for jobs another process added.
//
// # Pruning
//
// Run deletes succeeded and cancelled jobs once Options.Retention (30
// days) has passed since they finished, and failed jobs that long after
// they were dismissed, checking every Options.PruneInterval (1 hour) and
// deleting in batches. Failed jobs nobody has dismissed are kept.
//
// # Shutdown
//
// When Run's context ends, it stops claiming and waits for running
// handlers to return, up to Options.ShutdownTimeout (30 seconds). Then it
// cancels their contexts and waits the timeout again; a handler still
// running after that is left behind and Run returns, and its job runs again
// once its lease expires. A handler that returns an error after the
// shutdown cancel puts its job back to pending without using up the
// attempt, so the next start runs it again.
//
// All waiting goes through Options.Clock, so tests drive the queue with a
// clock.Fake. Only the database timeouts use real time.
package jobs
