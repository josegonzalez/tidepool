-- Whether the gateway is the only way in to an agent-enrolled host (PRD
-- §7.35.4), as its agent last said, used by internal/hosts. gateway_only
-- is 1 while the running sshd lets in nobody without a certificate, and
-- null before its first report. enforce_closed is 1 while the agent's
-- settings for that are in place, also when something undoes them. enforce_error is what keeps them from
-- being applied, undoes them or keeps the gateway out, '' or null for
-- nothing. enforce_changed_at is when any of these last changed, and
-- enforce_reported_at when the agent last said them.
-- enforce_recorded is '<gateway_only>:<enforce_error>' as the audit log
-- and the activity feed have it last, null for the state of a new host:
-- like trust_recorded (0049), it can lag behind.
--
-- enforce_confirmed_at and enforce_confirmed_by are when and which admin
-- confirmed that the host may be closed, null until then; enrolling it
-- again starts over. A join token with confirm_enforcement, which an admin
-- made, confirms it as the host enrolls.
ALTER TABLE hosts ADD COLUMN gateway_only INTEGER;
ALTER TABLE hosts ADD COLUMN enforce_error TEXT;
ALTER TABLE hosts ADD COLUMN enforce_changed_at TIMESTAMP;
ALTER TABLE hosts ADD COLUMN enforce_recorded TEXT;
ALTER TABLE hosts ADD COLUMN enforce_closed INTEGER;
ALTER TABLE hosts ADD COLUMN enforce_reported_at TIMESTAMP;
ALTER TABLE hosts ADD COLUMN enforce_confirmed_at TIMESTAMP;
ALTER TABLE hosts ADD COLUMN enforce_confirmed_by TEXT;
ALTER TABLE join_tokens ADD COLUMN confirm_enforcement INTEGER NOT NULL DEFAULT 0;
