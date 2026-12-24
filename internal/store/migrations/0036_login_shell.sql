-- The user's chosen login shell (PRD §7.9.2), used by internal/auth and
-- internal/vms: a name from the shell catalog (internal/loginshell),
-- never a path, or '' for the image's default (bash, or sh).
ALTER TABLE users ADD COLUMN login_shell TEXT NOT NULL DEFAULT '';
