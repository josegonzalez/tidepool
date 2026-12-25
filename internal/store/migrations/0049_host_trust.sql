-- Whether an agent-enrolled host's sshd follows the SSH CA's keys (PRD
-- §7.35.1), as its agent last said, used by internal/hosts. trust_error
-- is what keeps it from them, '' when it follows them, and null before
-- the agent's first report. trust_match_ca is the file of CA keys that a
-- Match block of its sshd names instead, '' or null for none.
-- trust_changed_at is when either last changed.
-- trust_recorded is the trust_error the audit log and the activity feed
-- have last, null for none: they are written at a limited rate, so it can
-- lag behind.
ALTER TABLE hosts ADD COLUMN trust_error TEXT;
ALTER TABLE hosts ADD COLUMN trust_match_ca TEXT;
ALTER TABLE hosts ADD COLUMN trust_changed_at TIMESTAMP;
ALTER TABLE hosts ADD COLUMN trust_recorded TEXT;
