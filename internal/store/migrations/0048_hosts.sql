-- Registered hosts (PRD §7.35, §10.1): host profiles and their
-- versions, hosts and their labels, used by internal/hosts.

-- A host profile is the registered-host counterpart of a template
-- (§7.35.2). Its versions hold the fields an admin set; the rest come
-- from host_defaults when a profile is read.
CREATE TABLE host_profiles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  current_version INTEGER NOT NULL,
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL
);

-- spec is the JSON object of the fields the version sets
-- (config.HostProfileSpec). published_by is the user who published it.
CREATE TABLE host_profile_versions (
  profile_id TEXT NOT NULL REFERENCES host_profiles(id) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  spec TEXT NOT NULL,
  published_by TEXT NOT NULL,
  published_at TIMESTAMP NOT NULL,
  PRIMARY KEY (profile_id, version)
);

-- A row is a registered host. mode is agent (enrolled with a host join
-- token, reached through its agent's tunnel) or agentless (registered by
-- an admin, reached at address and port). state is active or
-- deregistered; a deregistered host keeps its row, for its recordings and
-- audit history, and frees its name. profile_id has no foreign key, as
-- vms.template_id has none: a deregistered host keeps the id of a
-- profile deleted since. enrolled_by is the user who made
-- the join token or registered the host. agent_last_seen_at and
-- agent_version are the agent's, from its tunnel and heartbeats. relay
-- and relay_selector are for relays (§7.35.12), discovery_source_id,
-- discovery_ref and gone_at for discovered hosts (§7.35.13).
CREATE TABLE hosts (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL COLLATE NOCASE,
  profile_id TEXT NOT NULL,
  mode TEXT NOT NULL,                 -- agent | agentless
  address TEXT,
  port INTEGER NOT NULL DEFAULT 22,
  state TEXT NOT NULL,                -- active | deregistered
  agent_last_seen_at TIMESTAMP,
  agent_version TEXT,
  enrolled_by TEXT NOT NULL,
  enrolled_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL,
  deregistered_at TIMESTAMP,
  relay INTEGER NOT NULL DEFAULT 0,
  relay_selector TEXT,
  discovery_source_id TEXT,
  discovery_ref TEXT,
  gone_at TIMESTAMP
);
CREATE UNIQUE INDEX hosts_live_name ON hosts (name) WHERE deregistered_at IS NULL;
CREATE INDEX hosts_profile ON hosts (profile_id);

-- A host's labels (§7.35.8), one per key. source is enrollment (the
-- join token's), ui (set in the UI, API or CLI), agent (facts the agent
-- reports) or discovery.
CREATE TABLE host_labels (
  host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  key TEXT NOT NULL,
  value TEXT NOT NULL,
  source TEXT NOT NULL,               -- enrollment | ui | agent | discovery
  PRIMARY KEY (host_id, key)
);
CREATE INDEX host_labels_key ON host_labels (key, value);

-- The name an admin gives the host a host join token enrolls, instead of
-- the one its agent sends.
ALTER TABLE join_tokens ADD COLUMN host_name TEXT;
CREATE INDEX join_tokens_profile ON join_tokens (profile_id) WHERE profile_id IS NOT NULL;

-- Permission sets in the database now name host profiles by id, as they
-- do templates, so a rename doesn't change whom an enroll_hosts entry
-- covers. No profile existed before this migration, so a name an entry
-- already lists can't refer to one: an entry listing "*" keeps only "*",
-- and any other entry is taken out, with an audit entry per set.
INSERT INTO audit_events (at, actor_kind, actor_name, action, outcome, target_type, target_id, target_name, details)
SELECT CURRENT_TIMESTAMP, 'system', 'system', 'permission_set.update', 'success', 'permission_set', id, name,
  json_object('reason', 'host_profile_ids', 'enroll_hosts_before', json(json_extract(permissions, '$.enroll_hosts')))
FROM permission_sets
WHERE EXISTS (SELECT 1 FROM json_each(permission_sets.permissions, '$.enroll_hosts') e, json_each(e.value, '$.profiles') p
  WHERE p.value <> '*');

UPDATE permission_sets SET
  permissions = CASE
    WHEN EXISTS (SELECT 1 FROM json_each(permissions, '$.enroll_hosts') e, json_each(e.value, '$.profiles') p WHERE p.value = '*')
      THEN json_set(permissions, '$.enroll_hosts', json((
        SELECT json_group_array(json_set(e.value, '$.profiles', json('["*"]')))
        FROM json_each(permissions, '$.enroll_hosts') e
        WHERE EXISTS (SELECT 1 FROM json_each(e.value, '$.profiles') p WHERE p.value = '*'))))
    ELSE json_remove(permissions, '$.enroll_hosts')
  END,
  updated_at = CURRENT_TIMESTAMP
WHERE EXISTS (SELECT 1 FROM json_each(permissions, '$.enroll_hosts') e, json_each(e.value, '$.profiles') p WHERE p.value <> '*');
