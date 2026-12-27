-- The sessions of direct logins to registered hosts (PRD §7.35.4).
-- sudo and login_grant say what the lease's login came with: the user's own
-- account had sudo, and the grant that gave the login, '' for none.
-- recording is how the lease's sessions are recorded now. A lease that only
-- expired isn't ended, as its open sessions go on while its user has the
-- access; ended_at is when they lost it.
ALTER TABLE host_direct_leases ADD COLUMN sudo INTEGER NOT NULL DEFAULT 0;
ALTER TABLE host_direct_leases ADD COLUMN login_grant TEXT NOT NULL DEFAULT '';
ALTER TABLE host_direct_leases ADD COLUMN recording TEXT NOT NULL DEFAULT 'output_input';

-- The lease a direct session on a registered host logged in with.
ALTER TABLE sessions ADD COLUMN direct_lease TEXT;
CREATE INDEX sessions_direct_lease ON sessions (direct_lease) WHERE direct_lease IS NOT NULL AND ended_at IS NULL;
