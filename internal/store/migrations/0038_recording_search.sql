-- Recording search (PRD §7.30.1, §10.1), used by internal/recording/search.
--
-- recording_docs has a row for each indexed recording: doc numbers it,
-- as an INTEGER PRIMARY KEY so it stays the same across VACUUM, which a
-- table's implicit rowid doesn't. output_bytes and commands_bytes are
-- the indexed text's sizes, and truncated is set when a recording had
-- more text than the caps index. output_chunks is how many of its chunks
-- are output, numbered first; its command chunks follow.
CREATE TABLE recording_docs (
  doc INTEGER PRIMARY KEY,
  recording_id TEXT NOT NULL UNIQUE,
  indexed_at TIMESTAMP NOT NULL,
  output_bytes INTEGER NOT NULL DEFAULT 0,
  commands_bytes INTEGER NOT NULL DEFAULT 0,
  output_chunks INTEGER NOT NULL DEFAULT 0,
  truncated INTEGER NOT NULL DEFAULT 0
);

-- recording_text holds a recording's text in chunks of under 1.9 KiB,
-- so two fit a page, cut at line ends: output with terminal escapes
-- removed, and the command lines typed when the template captured input. A row's rowid is its doc
-- shifted left 16 bits plus the chunk's number, so a recording's rows
-- are one rowid range; at is the chunk's first event time in seconds
-- from the recording's start. The table keeps its text, as snippets
-- need it. Its prefix indexes for 2 and 3 characters make a search for
-- a word's start (go*, kub*) read one list rather than every word that
-- starts so; shorter prefixes are refused.
CREATE VIRTUAL TABLE recording_text USING fts5 (
  output, commands, at UNINDEXED,
  tokenize = 'unicode61 remove_diacritics 2',
  prefix = '2 3'
);

-- A recording's text goes with it: when its row is deleted, or it is
-- marked deleted, and when its doc is.
CREATE TRIGGER recording_docs_delete AFTER DELETE ON recording_docs BEGIN
  DELETE FROM recording_text WHERE rowid BETWEEN OLD.doc * 65536 AND OLD.doc * 65536 + 65535;
END;

CREATE TRIGGER recordings_delete_text AFTER DELETE ON recordings BEGIN
  DELETE FROM recording_docs WHERE recording_id = OLD.id;
END;

CREATE TRIGGER recordings_deleted_text AFTER UPDATE OF state ON recordings WHEN NEW.state = 'deleted' BEGIN
  DELETE FROM recording_docs WHERE recording_id = NEW.id;
END;
