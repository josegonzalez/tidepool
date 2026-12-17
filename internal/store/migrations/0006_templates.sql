-- Templates and their versions (PRD §7.2, §7.28), used by
-- internal/templates.

-- A template declared in the configuration file has the id "config:" and
-- its name in lower case, and source config; its row keeps its versions
-- for the servers made from them, even after the file stops declaring
-- it. Database templates have unique names without regard to case; a
-- declared template may share a name with one, which it then hides.
CREATE TABLE templates (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL COLLATE NOCASE,
  source TEXT NOT NULL,               -- database | config
  current_version INTEGER NOT NULL,
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL
);
CREATE UNIQUE INDEX templates_database_name ON templates (name) WHERE source = 'database';

-- spec is the JSON object of the fields the version sets
-- (config.TemplateSpec); the rest come from the defaults block when the
-- version is read. published_by is the user who published it, or
-- "config" for a declared template. apply_policy records the publish
-- dialog's "apply policy changes to running servers".
CREATE TABLE template_versions (
  template_id TEXT NOT NULL REFERENCES templates(id) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  spec TEXT NOT NULL,
  published_by TEXT NOT NULL,
  published_at TIMESTAMP NOT NULL,
  apply_policy INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (template_id, version)
);

-- Permission sets in the database now name templates by id, so a rename
-- doesn't change who may use a template. No template existed before this
-- migration, so a name a set already lists can't refer to one: each such
-- name is taken out ("*" stays), with an audit entry per set naming what
-- was removed.
INSERT INTO audit_events (at, actor_kind, actor_name, action, outcome, target_type, target_id, target_name, details)
SELECT CURRENT_TIMESTAMP, 'system', 'system', 'permission_set.update', 'success', 'permission_set', id, name,
  json_object('reason', 'template_ids', 'templates_removed',
    json((SELECT json_group_array(value) FROM json_each(permission_sets.permissions, '$.templates') WHERE value <> '*')))
FROM permission_sets
WHERE EXISTS (SELECT 1 FROM json_each(permission_sets.permissions, '$.templates') WHERE value <> '*');

UPDATE permission_sets SET
  permissions = CASE
    WHEN EXISTS (SELECT 1 FROM json_each(permissions, '$.templates') WHERE value = '*')
      THEN json_set(permissions, '$.templates', json('["*"]'))
    ELSE json_remove(permissions, '$.templates')
  END,
  updated_at = CURRENT_TIMESTAMP
WHERE EXISTS (SELECT 1 FROM json_each(permissions, '$.templates') WHERE value <> '*');
