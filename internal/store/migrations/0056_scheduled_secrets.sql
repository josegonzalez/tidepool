-- Scheduled refreshes of a running server's secrets (PRD §7.19.2). When the
-- next one is due, NULL until the server runs, and when it was first tried,
-- NULL before; whether the one under way
-- (secrets_refresh_at) is scheduled, which has no progress line; when the
-- server last fetched its secrets, at a start or a refresh; and how many
-- scheduled ones failed in a row, since when, and why the last did. The
-- owner's refs that the last refresh skipped are kept by name, so each is
-- logged once.
ALTER TABLE vms ADD COLUMN secrets_refresh_due_at TIMESTAMP;
ALTER TABLE vms ADD COLUMN secrets_refresh_tried_at TIMESTAMP;
ALTER TABLE vms ADD COLUMN secrets_refresh_scheduled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vms ADD COLUMN secrets_refreshed_at TIMESTAMP;
ALTER TABLE vms ADD COLUMN secrets_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vms ADD COLUMN secrets_failing_since TIMESTAMP;
ALTER TABLE vms ADD COLUMN secrets_error TEXT NOT NULL DEFAULT '';
ALTER TABLE vms ADD COLUMN secrets_skipped TEXT NOT NULL DEFAULT '';
