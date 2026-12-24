-- Home seeding (PRD §7.9.2.1), used by internal/homefiles and
-- internal/vms. A template's home files live in its versions' specs
-- (home_files); these are the users' own.

-- A user's home files: a path relative to the home, unique per user,
-- its mode's permission bits and its text, which may use the variables
-- of §7.9.2.1. secret_ref is for §7.19's secret refs, refused until
-- they arrive.
CREATE TABLE home_files (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  path TEXT NOT NULL,
  mode INTEGER NOT NULL,
  content TEXT NOT NULL,
  secret_ref TEXT,
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL,
  UNIQUE (user_id, path)
);

-- A user's uploaded archives, unpacked after the home files, oldest
-- first: at most 50MB each and 200MB per user. format is tar, tar.gz or
-- zip, sha256 the hex digest of the archive's bytes.
CREATE TABLE home_archives (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  name TEXT NOT NULL,
  format TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  uploaded_at TIMESTAMP NOT NULL
);
CREATE INDEX home_archives_user ON home_archives (user_id, uploaded_at);

-- An archive's bytes, in pieces of at most 1 MiB, so storing and
-- serving one never holds it whole in memory.
CREATE TABLE home_archive_chunks (
  archive_id TEXT NOT NULL REFERENCES home_archives (id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  data BLOB NOT NULL,
  PRIMARY KEY (archive_id, seq)
);

-- When a home was seeded: a home volume's, and a server's own home
-- (a fresh home, or the instance's disk on a provider without volumes).
-- A home with none is new, so its server's bootstrap seeds it; a volume
-- made from a snapshot is seeded as it is made. Homes that exist already
-- were made before seeding, so they count as seeded, except an unclaimed
-- pool server's, which has no owner's home yet.
ALTER TABLE volumes ADD COLUMN seeded_at TIMESTAMP;
ALTER TABLE vms ADD COLUMN home_seeded_at TIMESTAMP;
UPDATE volumes SET seeded_at = created_at WHERE kind = 'home';
UPDATE vms SET home_seeded_at = bootstrapped_at WHERE bootstrapped_at IS NOT NULL AND coalesce(owner_id, '') != ''
  AND coalesce(pool_state, '') != 'unclaimed';
