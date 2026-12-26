-- command_bytes is the full length of a session's command line when more
-- than command keeps, NULL for a whole one (PRD §7.15). Whether one from
-- before this was cut isn't known.
ALTER TABLE sessions ADD COLUMN command_bytes INTEGER;
