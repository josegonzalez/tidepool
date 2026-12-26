-- The review each break-glass grant opens (PRD §7.35.7), used by
-- internal/hosts, which stays open until an admin completes it: outcome,
-- reviewer_id and completed_at are null until then. grant_id is an
-- access_grants row (0054) with the source 'breakglass'. reason is the
-- user's own, and token_name the API token it was made with, kept as the
-- token may be deleted; null for a browser session. outcome is
-- 'justified' or 'not_justified'.
CREATE TABLE breakglass_reviews (
  grant_id TEXT PRIMARY KEY REFERENCES access_grants(id) ON DELETE CASCADE,
  reason TEXT NOT NULL,
  token_name TEXT,
  outcome TEXT CHECK (outcome IN ('justified', 'not_justified')),
  notes TEXT NOT NULL DEFAULT '',
  reviewer_id TEXT,
  completed_at TIMESTAMP
);
CREATE INDEX breakglass_reviews_open ON breakglass_reviews (completed_at);
