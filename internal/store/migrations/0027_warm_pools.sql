-- Warm pools (PRD §7.5), used by internal/vms.

-- A pool server is a vms row with no owner (owner_id ''), pool_state
-- unclaimed, kept out of users' lists and quotas, its cost billed to
-- the pool. A claim gives it an owner and makes pool_state claimed.
-- pool_state was written 'ready' for an unclaimed server before; none
-- were ever made, but any such row is moved over.
UPDATE vms SET pool_state = 'unclaimed' WHERE pool_state = 'ready';
CREATE INDEX vms_pool ON vms (template_id, region, created_at) WHERE pool_state = 'unclaimed';

-- Each template's pool: how many of its pool servers failed in a row
-- since one last became ready, the last failure's error and when, so a
-- pool that can't fill shows on the "Needs attention" page and refills
-- one server at a time until one succeeds.
CREATE TABLE pool_status (
  template_id TEXT PRIMARY KEY,
  failures INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  failed_at TIMESTAMP
);
