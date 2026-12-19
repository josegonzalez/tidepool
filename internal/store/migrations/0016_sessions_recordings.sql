-- Sessions and their recordings (PRD §7.15, §10.1), used by
-- internal/recording.

-- A session is one shell, command or subsystem a user ran on a target
-- (target_kind vm, or host once registered hosts come), kept after it
-- ends for the record. seq numbers sessions in the order they started,
-- for the lists' pages. target_name is the target's name when the
-- session started. kind is ssh (a shell), exec (a command), sftp, or
-- the kinds later paths add (mosh, web, direct_ssh, direct_mosh, job);
-- path is gateway or direct. command is an exec session's command line,
-- or a subsystem's name, cut to 4 KiB; exit_status is the status the
-- target sent, null when it sent none (a signal, or the session ended
-- first). end_reason says why it ended: exit, signal, client_closed,
-- target_closed, recording_failed, server_restart. bytes_in and
-- bytes_out count what the user sent and received.
CREATE TABLE sessions (
  id TEXT PRIMARY KEY,
  seq INTEGER NOT NULL UNIQUE,
  target_kind TEXT NOT NULL,
  target_id TEXT NOT NULL,
  target_name TEXT NOT NULL DEFAULT '',
  user_id TEXT NOT NULL,
  login TEXT,
  grant_id TEXT,
  relay_host_id TEXT,
  credential_ref_id TEXT,
  kind TEXT NOT NULL,
  path TEXT NOT NULL,
  command TEXT,
  pty INTEGER NOT NULL DEFAULT 0,
  started_at TIMESTAMP NOT NULL,
  ended_at TIMESTAMP,
  end_reason TEXT,
  exit_status INTEGER,
  client_addr TEXT,
  bytes_in INTEGER NOT NULL DEFAULT 0,
  bytes_out INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX sessions_target ON sessions (target_kind, target_id, seq);
CREATE INDEX sessions_user ON sessions (user_id, seq);
CREATE INDEX sessions_open ON sessions (ended_at) WHERE ended_at IS NULL;

-- A session's terminal capture, an asciicast v2 file under
-- <data_dir>/recordings/YYYY/MM/DD/<id>.cast (§10.2); a session whose
-- policy is off, or that is metadata only (§7.11.4), has none. policy is
-- the template's recording policy when the session started (output or
-- output_input). state is recording while the session runs and local
-- once its file is closed; archived, rehydrated and deleted come with
-- the archive (§7.16). local_path is relative to the data directory.
-- size_bytes and sha256 are the closed file's. incomplete marks a
-- recording that stopped early: a write or fsync failed, which ended
-- its session, or the server stopped while it ran. archive_after,
-- local_retention and archive_retention are the retention values in
-- seconds that applied when the session started (§7.16). The search
-- index (recording_text, §7.30.1) comes with search.
CREATE TABLE recordings (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL UNIQUE,
  policy TEXT NOT NULL CHECK (policy IN ('output', 'output_input')),
  state TEXT NOT NULL CHECK (state IN ('recording', 'local', 'archived', 'rehydrated', 'deleted')),
  local_path TEXT,
  archive_ref TEXT,
  size_bytes INTEGER,
  sha256 TEXT,
  incomplete INTEGER NOT NULL DEFAULT 0,
  legal_hold INTEGER NOT NULL DEFAULT 0,
  indexed_at TIMESTAMP,
  archive_after INTEGER,
  local_retention INTEGER,
  archive_retention INTEGER
);
CREATE INDEX recordings_state ON recordings (state);
