-- What in an agent-enrolled host's sshd settings may keep the gateway out
-- for a while (PRD §7.35.1), as its agent last said, with the line that an
-- admin adds against it, used by internal/hosts. '' for nothing. It comes
-- with trust_error (0049), and trust_changed_at is also when it changed.
ALTER TABLE hosts ADD COLUMN sshd_warning TEXT NOT NULL DEFAULT '';
