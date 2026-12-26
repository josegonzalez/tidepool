-- What the agent of a deregistered host undid on it (PRD §7.35.11), used by
-- internal/hosts. cleanup is '' for a live host, for one without an agent and
-- for one deregistered before this, 'pending' until the agent has said what it
-- did, 'done', or 'partial' when it left something. remove_homes says that the
-- homes of the accounts it made go too. cleanup_removed and cleanup_left are
-- JSON lists of what the agent said, at cleanup_at.
ALTER TABLE hosts ADD COLUMN cleanup TEXT NOT NULL DEFAULT '' CHECK (cleanup IN ('', 'pending', 'done', 'partial'));
ALTER TABLE hosts ADD COLUMN remove_homes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN cleanup_removed TEXT NOT NULL DEFAULT '[]';
ALTER TABLE hosts ADD COLUMN cleanup_left TEXT NOT NULL DEFAULT '[]';
ALTER TABLE hosts ADD COLUMN cleanup_at DATETIME;
