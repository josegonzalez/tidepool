-- The files of scp and sftp sessions (PRD §7.11.4, §10.1), used by
-- internal/recording.

-- transfer names the protocol of a file transfer session (scp, sftp or
-- rsync), null for any other session. files_incomplete marks a transfer
-- whose file list stopped early: the gateway couldn't follow its
-- protocol, or the control server stopped while it ran. files_omitted
-- counts the files past the 1000 a session lists.
ALTER TABLE sessions ADD COLUMN transfer TEXT;
ALTER TABLE sessions ADD COLUMN files_incomplete INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN files_omitted INTEGER NOT NULL DEFAULT 0;

-- A file an scp or sftp session moved, or tried to, in the order it
-- started (seq, from 1), never its contents. path is the file's path on
-- the server, cut to 1 KiB. size_bytes is the size scp announced, or for
-- sftp the furthest offset read or written; transferred_bytes counts
-- the file's bytes that went through the gateway. outcome is complete,
-- partial (the session or the client stopped first), failed (error
-- holds the message of the side that failed it) or unknown (the list
-- stopped while the file was being moved).
CREATE TABLE session_files (
  session_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  path TEXT NOT NULL,
  direction TEXT NOT NULL CHECK (direction IN ('upload', 'download')),
  size_bytes INTEGER NOT NULL,
  transferred_bytes INTEGER NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('complete', 'partial', 'failed', 'unknown')),
  error TEXT,
  PRIMARY KEY (session_id, seq)
) WITHOUT ROWID;
