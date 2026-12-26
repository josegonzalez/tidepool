-- Who stands behind a registered host's name and its machine (PRD
-- §7.11.2, §7.11.7), used by internal/hosts, internal/hostkeys and
-- internal/gateway. named_by_admin is 1 when an admin registered the host
-- or made the join token that first enrolled it: a host another user
-- enrolled doesn't take the name of a server shared with someone.
-- enrolled_by_admin is 1 when an admin registered it or made the token
-- that enrolled it last: its agent's word on SSH host keys counts for more
-- than that of a host another user enrolled; agent_enrolled_by is that
-- token's creator when it enrolled the host again, NULL when that is
-- enrolled_by. For hosts from before this, the last enroller comes from the
-- join tokens they used, which are deleted a while after they expire: a
-- host whose token is gone counts as a user's, as does one enrolled by an
-- admin through the proxy's admin group, which isn't stored.
ALTER TABLE hosts ADD COLUMN named_by_admin INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN enrolled_by_admin INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN agent_enrolled_by TEXT;
UPDATE hosts SET named_by_admin = 1
  WHERE mode = 'agentless' OR enrolled_by IN (SELECT id FROM users WHERE role = 'admin');
UPDATE hosts SET enrolled_by_admin = 1 WHERE mode = 'agentless';
UPDATE hosts SET agent_enrolled_by = (SELECT t.created_by FROM join_tokens t WHERE t.kind = 'host'
  AND t.used_by = 'host:' || hosts.id ORDER BY t.used_at DESC, t.id LIMIT 1) WHERE mode <> 'agentless';
UPDATE hosts SET enrolled_by_admin = 1
  WHERE agent_enrolled_by IN (SELECT id FROM users WHERE role = 'admin');
UPDATE hosts SET agent_enrolled_by = NULL WHERE agent_enrolled_by = enrolled_by;

-- dismissed is 1 for a key an admin dismissed that the machine's own agent
-- reports: it isn't pinned from a report again until an admin accepts it.
-- contested is 1 for a key the machine has replaced that turned out to be
-- another machine's: open connections made with it close.
-- source has a third value, pasted, and waiting (pending or changed) keys
-- can also have the source agent: a registered host's report that is held
-- back, as one of its keys is known for another machine.
ALTER TABLE host_keys ADD COLUMN dismissed INTEGER NOT NULL DEFAULT 0;
ALTER TABLE host_keys ADD COLUMN contested INTEGER NOT NULL DEFAULT 0;
CREATE INDEX host_keys_fingerprint ON host_keys (fingerprint);
