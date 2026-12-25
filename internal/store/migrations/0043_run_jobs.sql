-- Non-interactive jobs (PRD §7.31, §10.1), used by internal/runs.

-- A row is a job a user started: a server made for it (vms.is_job), one
-- command run on it as the user, its output and its artifacts. state is
-- starting (the server is being made), running (the command runs on the
-- server), collecting (its artifacts are read), or a final one: passed,
-- failed (the command's exit status wasn't 0), timed_out, canceled or
-- errored (the job couldn't run to its end; error says why). outcome is
-- the final state a collecting job takes once its artifacts are read.
-- token signs the result the server's job runner reports. attached is 1
-- once the job's command was sent to its server to be started, and 2 once
-- the server said it has it: from 1 on it is only followed, never started
-- again, so a server that lost the command (as after a reboot) ends the
-- job errored. keep_refused is why a
-- failed job that asked to keep its server didn't: the owner's server
-- quota that refused it. output_bytes is how much of
-- the output the control server holds, and output_truncated whether the
-- command wrote more than is kept. artifacts_state is none, collected,
-- too_large, failed or expired; artifacts_ref names the bundle in the
-- archive backend once it is there. keep_until is when the output and
-- artifacts are deleted. seq orders jobs by when they were made.
CREATE TABLE run_jobs (
  id TEXT PRIMARY KEY,
  seq INTEGER NOT NULL UNIQUE,
  user_id TEXT NOT NULL,
  vm_id TEXT NOT NULL,
  template_id TEXT NOT NULL,
  command TEXT NOT NULL,
  artifact_path TEXT,
  keep_on_failure INTEGER NOT NULL DEFAULT 0,
  max_runtime_seconds INTEGER NOT NULL,
  client_ip TEXT NOT NULL DEFAULT '',
  token TEXT NOT NULL,
  attached INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL,
  outcome TEXT,
  error TEXT,
  exit_code INTEGER,
  signal TEXT,
  cancel_requested INTEGER NOT NULL DEFAULT 0,
  server_kept INTEGER NOT NULL DEFAULT 0,
  keep_refused TEXT,
  output_bytes INTEGER NOT NULL DEFAULT 0,
  output_truncated INTEGER NOT NULL DEFAULT 0,
  artifacts_state TEXT NOT NULL DEFAULT 'none',
  artifacts_bytes INTEGER NOT NULL DEFAULT 0,
  artifacts_files INTEGER NOT NULL DEFAULT 0,
  artifacts_ref TEXT,
  artifacts_error TEXT,
  created_at TIMESTAMP NOT NULL,
  started_at TIMESTAMP,
  ended_at TIMESTAMP,
  keep_until TIMESTAMP
);
CREATE INDEX run_jobs_user ON run_jobs (user_id, seq);
CREATE INDEX run_jobs_live ON run_jobs (state) WHERE state IN ('starting', 'running', 'collecting');
CREATE INDEX run_jobs_vm ON run_jobs (vm_id);

-- The files of a job's artifacts, as its bundle lists them: the first
-- ones, in the bundle's order, each path cut to 4 KiB and the paths
-- together to 256 KiB.
CREATE TABLE run_job_files (
  job_id TEXT NOT NULL REFERENCES run_jobs (id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  path TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  PRIMARY KEY (job_id, seq)
);

-- A job server whose template doesn't attach volumes to jobs has a home
-- of its own on its disk, whatever the template's home mode.
ALTER TABLE vms ADD COLUMN bare_home INTEGER NOT NULL DEFAULT 0;

-- Whether a cost period is a job server's, whose hours count as job
-- hours rather than server hours (§7.21.1).
ALTER TABLE cost_ledger ADD COLUMN job INTEGER NOT NULL DEFAULT 0;
