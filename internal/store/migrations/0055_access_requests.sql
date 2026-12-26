-- Requests for a login on registered hosts for a limited time (PRD
-- §7.35.6), used by internal/hosts. login, sudo and label_selector are as
-- in access_grants (0054). state is 'pending', 'approved', 'denied',
-- 'cancelled' or 'expired'; a pending one past expires_at has expired,
-- whatever its state still says. grant_id is an approved one's grant.
CREATE TABLE access_requests (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  login TEXT NOT NULL,
  sudo INTEGER NOT NULL DEFAULT 0,
  label_selector TEXT,
  reason TEXT NOT NULL,
  duration_seconds INTEGER NOT NULL,
  state TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL,
  expires_at TIMESTAMP NOT NULL,
  decided_at TIMESTAMP,
  grant_id TEXT
);
CREATE INDEX access_requests_state ON access_requests (state, created_at);
CREATE INDEX access_requests_user ON access_requests (user_id, created_at);
-- The hosts a request is for: those that matched when it was made.
CREATE TABLE access_request_hosts (
  request_id TEXT NOT NULL REFERENCES access_requests(id) ON DELETE CASCADE,
  host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  PRIMARY KEY (request_id, host_id)
);
-- What each approver last said: decision is 'approve' or 'deny'.
CREATE TABLE access_approvals (
  request_id TEXT NOT NULL REFERENCES access_requests(id) ON DELETE CASCADE,
  approver_id TEXT NOT NULL,
  decision TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  at TIMESTAMP NOT NULL,
  PRIMARY KEY (request_id, approver_id)
);
-- The hosts each approver approved for, which are those they were shown:
-- an approval counts only there, and only while its approver may still
-- approve. as_admin is set when they acted as an admin, not by their
-- permission sets alone.
CREATE TABLE access_approval_hosts (
  request_id TEXT NOT NULL REFERENCES access_requests(id) ON DELETE CASCADE,
  approver_id TEXT NOT NULL,
  host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  as_admin INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (request_id, approver_id, host_id)
);
