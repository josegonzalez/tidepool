-- Recording archive and retention (PRD §7.16), used by internal/recording.
-- archive_ref names the archived copy as <backend>:<key>, the key being
-- the object's whole name in that backend. archived_at is when the copy
-- reached the archive backend. rehydrated_at is when a copy was fetched
-- back from the archive for playback; the local retention of a
-- rehydrated copy runs from it. deleting_at is when the deletion of the
-- archived copy began: from then the deletion finishes whatever a legal
-- hold does meanwhile. deleted_at is when the recording was deleted for
-- good. archive_error is why its last archive run failed, and
-- archive_failed_at when, both cleared once it is archived; they put it
-- on "Needs attention".
ALTER TABLE recordings ADD COLUMN archived_at TIMESTAMP;
ALTER TABLE recordings ADD COLUMN rehydrated_at TIMESTAMP;
ALTER TABLE recordings ADD COLUMN deleting_at TIMESTAMP;
ALTER TABLE recordings ADD COLUMN deleted_at TIMESTAMP;
ALTER TABLE recordings ADD COLUMN archive_error TEXT;
ALTER TABLE recordings ADD COLUMN archive_failed_at TIMESTAMP;
CREATE INDEX recordings_archive_failed ON recordings (archive_failed_at) WHERE archive_failed_at IS NOT NULL;
-- The orphan sweep asks whether a row names each recording file.
CREATE INDEX recordings_local_path ON recordings (local_path) WHERE local_path IS NOT NULL;
