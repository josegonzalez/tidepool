-- The durable job queue (PRD §9, §7.34), used by internal/jobs.
CREATE TABLE jobs (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  state TEXT NOT NULL,                -- pending | running | succeeded | failed | cancelled
  vm_id TEXT,
  payload TEXT NOT NULL,
  dedupe_key TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL,      -- 0 retries until the job succeeds
  next_run_at TIMESTAMP NOT NULL,
  lease_token TEXT,
  lease_expires_at TIMESTAMP,
  lease_expiries INTEGER NOT NULL DEFAULT 0,  -- attempts in a row whose worker stopped
  error TEXT,
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL,
  finished_at TIMESTAMP,
  dismissed_at TIMESTAMP            -- a failed job an admin dismissed
);

-- Workers look for due pending jobs and running jobs whose lease expired.
CREATE INDEX jobs_pending ON jobs (next_run_at) WHERE state = 'pending';
CREATE INDEX jobs_running ON jobs (lease_expires_at) WHERE state = 'running';
CREATE INDEX jobs_vm ON jobs (vm_id) WHERE vm_id IS NOT NULL;
-- Pruning looks for final jobs by when they finished.
CREATE INDEX jobs_finished ON jobs (finished_at) WHERE finished_at IS NOT NULL;

-- At most one active job per kind and dedupe key.
CREATE UNIQUE INDEX jobs_dedupe ON jobs (kind, dedupe_key)
  WHERE dedupe_key IS NOT NULL AND state IN ('pending', 'running');
