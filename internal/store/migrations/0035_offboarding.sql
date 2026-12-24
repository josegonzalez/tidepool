-- User offboarding (PRD §7.26.2), used by internal/auth,
-- internal/offboard and internal/vms.

-- volumes_delete_after (0003) is when a disabled user's data is deleted.
-- offboard_warned is the lead, in seconds, of the last warning admins
-- were given before it (7 days, then 1 day), at offboard_warned_at; the
-- data is never deleted before the 1-day warning has had a full day.
-- An offboarding hold (offboard_hold_reason, offboard_hold_by,
-- offboard_hold_at) keeps the data past the date until it is released.
-- offboarded_at is when the deletion finished; offboard_kept lists, as a
-- JSON array of lines, what it left (snapshots a template seeds from,
-- volumes and snapshots the provider can't delete). Enabling the user
-- clears them all.
ALTER TABLE users ADD COLUMN offboard_warned INTEGER;
ALTER TABLE users ADD COLUMN offboard_warned_at TIMESTAMP;
ALTER TABLE users ADD COLUMN offboard_hold_reason TEXT;
ALTER TABLE users ADD COLUMN offboard_hold_by TEXT;
ALTER TABLE users ADD COLUMN offboard_hold_at TIMESTAMP;
ALTER TABLE users ADD COLUMN offboarded_at TIMESTAMP;
ALTER TABLE users ADD COLUMN offboard_kept TEXT;

-- Users disabled before offboarding existed were never warned: -1 marks
-- them, so their first sweep gives the 7-day warning with a full 7 days,
-- even when their date already passed, never a 1-day surprise.
UPDATE users SET offboard_warned = -1 WHERE disabled_at IS NOT NULL;

-- When offboarding started deleting the sync home's objects: from then
-- the deletion always finishes, whatever a hold or an enable says.
ALTER TABLE sync_homes ADD COLUMN deleting_at TIMESTAMP;

-- A sync home moving from one user to another (an admin's volume
-- transfer): stage is copy (objects being copied to the target's
-- prefixes) or delete (rows moved to the target, the source's objects
-- being deleted); the row goes when the move is done. A user has at most one
-- move from them and one to them.
CREATE TABLE home_transfers (
  from_user TEXT PRIMARY KEY,
  to_user TEXT NOT NULL UNIQUE,
  stage TEXT NOT NULL,
  started_by TEXT,
  started_at TIMESTAMP NOT NULL
);
