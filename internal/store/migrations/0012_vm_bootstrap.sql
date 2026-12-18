-- Bootstrap and heartbeats (PRD §7.4.1, §7.6.3), used by internal/vms.

-- A bootstrap step's lines in the progress log name the step (sshd,
-- setup_script or account) and its status (started, succeeded, retrying
-- or failed); other lines leave both NULL.
ALTER TABLE vm_events ADD COLUMN step TEXT;
ALTER TABLE vm_events ADD COLUMN status TEXT;

-- bootstrap_run names the server's current bootstrap, made when its
-- agent first asks for its steps while the server is provisioning or
-- bootstrapping, and cleared when it leaves those states: the agent's
-- progress counts only for the run it names. bootstrap_steps are the
-- run's steps, comma-separated; reports of other steps are refused.
-- bootstrap_token is the join token the certificate of the agent that
-- made the run comes from, directly or by renewal: a create that makes
-- a new instance counts a run as that instance's only when it names the
-- instance's token.
-- bootstrap_lines counts the run's lines in the progress log, which are
-- capped. bootstrapped_at is when a run last succeeded on the server's
-- instance: the create reads it to go straight to running, and a server
-- that has it doesn't run the setup script again. A create that makes a
-- new instance clears all four. agent_version is the version the
-- agent's last hello named.
ALTER TABLE vms ADD COLUMN bootstrap_run TEXT;
ALTER TABLE vms ADD COLUMN bootstrap_steps TEXT;
ALTER TABLE vms ADD COLUMN bootstrap_token TEXT;
ALTER TABLE vms ADD COLUMN bootstrap_lines INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vms ADD COLUMN bootstrapped_at TIMESTAMP;
ALTER TABLE vms ADD COLUMN agent_version TEXT;
