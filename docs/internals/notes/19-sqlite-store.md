# #19 Add SQLite store and migrations

## What the PRD said

§7.33.1 said all control state lives in one SQLite database at `/data/tidepool.db`, and §10.1 listed its tables. It said nothing about the database's settings, how concurrent writers are handled, how the schema is created and upgraded, or what happens when a database comes from a newer release.

## What was done

`internal/store` opens the database in WAL mode with foreign keys on, `synchronous=FULL` and a 5 second busy timeout, with one writer connection (transactions begin with `BEGIN IMMEDIATE`) and a pool of four read-only connections. A new database file gets mode `0600`. The schema is one directory of embedded `NNNN_name.sql` migrations, applied in order at startup, each in its own transaction with foreign key enforcement off and a `foreign_key_check` before commit that fails only on violations the migration added, and recorded in `schema_migrations`. Startup refuses a database with a migration newer than the binary knows, or with recorded migrations that don't match the binary's, checking inside each migration's write transaction. It also refuses a file that can't switch to WAL mode. Times are stored in UTC in SQLite's text format. §7.33.1 now has bullets for the database file and the schema.

## Why

A single writer connection is the simplest way to never see `SQLITE_BUSY` inside the process, and the read pool keeps long reads (recording search, the activity feed) from holding up writes. `synchronous=FULL` rather than the common `NORMAL` because a commit lost to a power loss could be OpenTofu state for a resource that exists, and at the v1 scale the extra sync per commit costs little. One migrations directory instead of per-package registration gives the schema a single order, so a migration can refer to any earlier table. Refusing a newer or mismatched schema stops an older binary from running against tables it doesn't understand after a rollback; the error points at running the newer release or restoring a backup. The `0600` mode keeps token hashes and provider state readable only by the server's user.
