-- Legal hold on recordings (PRD §7.30.4), used by internal/recording.
-- legal_hold (from 0016) exempts a recording from every retention
-- deletion; these columns say why, who placed the hold (a user id) and
-- when. All three are cleared when the hold is lifted.
ALTER TABLE recordings ADD COLUMN legal_hold_reason TEXT;
ALTER TABLE recordings ADD COLUMN legal_hold_by TEXT;
ALTER TABLE recordings ADD COLUMN legal_hold_at TIMESTAMP;
CREATE INDEX recordings_held ON recordings (legal_hold_at) WHERE legal_hold = 1;
