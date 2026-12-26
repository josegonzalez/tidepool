-- What the certificates for a registered host name (PRD §7.35.3), used by
-- internal/hosts. cert_names is what an admin set: 'host' for the host's own
-- name alone, 'login' for the plain login besides it. Hosts from before this
-- don't know their own name yet, so they get 'login'. For an agent-enrolled
-- host names_applied says that its agent had sshd take the host's name, on
-- the tunnel opened at names_opened_at, which gives its certificates that
-- name alone, and names_error what keeps the agent from it. names_recorded
-- is names_applied as it was audited last.
ALTER TABLE hosts ADD COLUMN cert_names TEXT NOT NULL DEFAULT 'login' CHECK (cert_names IN ('host', 'login'));
ALTER TABLE hosts ADD COLUMN names_applied INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN names_error TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN names_opened_at DATETIME;
ALTER TABLE hosts ADD COLUMN names_recorded INTEGER NOT NULL DEFAULT 0;
