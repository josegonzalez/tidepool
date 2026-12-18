-- The address an agent certificate was issued to (PRD §7.4.4), by a join
-- or a renewal, so a renewal from another address than the one that got
-- the certificate it replaces is audited (agent_cert.address_change).
ALTER TABLE agent_certs ADD COLUMN client_ip TEXT;
