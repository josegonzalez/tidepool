-- The accounts agents made on registered hosts for users of their own
-- (PRD §7.35.3), used by internal/hosts: one a user and host, made when
-- the user first connects to it. asked_at is set while its agent is asked
-- to make or reopen one, until it is known whether it did, and made_at
-- once it did. From then on the row stays for as long as the host is
-- registered, since the account does: its login is that user's there, and
-- nobody else's sets give it. user_id is "made:<login>" for an account an
-- agent reported that is no user's here. sudo is set before the agent
-- gives the account sudo and unset once it took it away, which is due from
-- sudo_lost_at on; sudo_given is what the agent last said. revoked_at is
-- set when the user loses the account, and ended_at once the agent has locked it and ended its processes.
CREATE TABLE host_accounts (
  host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL,
  login TEXT NOT NULL,
  uid INTEGER NOT NULL,
  gid INTEGER NOT NULL,
  sudo INTEGER NOT NULL DEFAULT 0,
  sudo_given INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMP NOT NULL,
  asked_at TIMESTAMP,
  made_at TIMESTAMP,
  sudo_lost_at TIMESTAMP,
  revoked_at TIMESTAMP,
  ended_at TIMESTAMP,
  PRIMARY KEY (host_id, user_id)
);
CREATE UNIQUE INDEX host_accounts_login ON host_accounts (host_id, login);
CREATE INDEX host_accounts_user ON host_accounts (user_id);
