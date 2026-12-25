-- Dotfiles, setup hooks and the repo given at create (PRD §7.20), used
-- by internal/dotfiles and internal/vms.

-- A user's dotfiles settings, which apply to every new home of theirs:
-- repo is the dotfiles repository's URL, command what installs it once
-- cloned ('' for the first install script the repository has), and
-- script the user's own setup script, run after it. A user without a
-- row has none. users.dotfiles_repo and users.setup_script (0003) were
-- never used and stay empty.
CREATE TABLE user_dotfiles (
  user_id TEXT PRIMARY KEY,
  repo TEXT NOT NULL DEFAULT '',
  command TEXT NOT NULL DEFAULT '',
  script TEXT NOT NULL DEFAULT '',
  updated_at TIMESTAMP NOT NULL
);

-- The repository a server was created with and the branch to check out
-- ('' for the repository's default), cloned by the agent's repo step.
ALTER TABLE vms ADD COLUMN repo TEXT NOT NULL DEFAULT '';
ALTER TABLE vms ADD COLUMN repo_branch TEXT NOT NULL DEFAULT '';

-- A run of the owner's dotfiles asked for on a running server (PRD
-- §7.20.1): when it was asked, NULL when none is under way, its id (the
-- id of the progress line that started it, which the agent's reports
-- of it carry), and how many progress lines it wrote.
ALTER TABLE vms ADD COLUMN dotfiles_run_at TIMESTAMP;
ALTER TABLE vms ADD COLUMN dotfiles_run_id INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vms ADD COLUMN dotfiles_run_lines INTEGER NOT NULL DEFAULT 0;

-- dotfiles_pending is set when the dotfiles step of the server's
-- bootstrap run couldn't read the owner's settings: the run's end then
-- leaves the home new, so the next run tries again.
ALTER TABLE vms ADD COLUMN dotfiles_pending INTEGER NOT NULL DEFAULT 0;

-- Homes that outlive their servers and that only a server can tell are
-- new, and that still wait for their owner's dotfiles: home is 'sync'
-- for the user's sync home, and 'network:' and a template's id for
-- their network home on it. A row is made when a server's sync restore
-- or network mount finds the home new in a run with a dotfiles step,
-- and removed when a dotfiles step ran on the home, so a run that ended
-- between the two leaves the dotfiles to the home's next server.
CREATE TABLE home_dotfiles_pending (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  home TEXT NOT NULL,
  since TIMESTAMP NOT NULL,
  PRIMARY KEY (user_id, home)
);
