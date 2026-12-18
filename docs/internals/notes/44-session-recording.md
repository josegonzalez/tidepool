# #44 Session recording and playback

## What the PRD said

§7.15 said each template sets a recording policy (`off`, `output`, `output_input`), that recordings are asciicast v2 with markers for Tidepool's events, that non-PTY exec sessions record their command line, exit status and byte counts, and that file transfers are metadata only. §7.11.4 said the file names and sizes of scp and sftp transfers are recorded. §10.1 listed the `sessions` and `recordings` tables and the `recording_text` FTS5 table, §13.4 the sessions and recordings endpoints, and §14.4 the session player with Download .cast, Export bundle, Legal hold and search in the session. Nothing said what a session is when a connection carries several channels, what happens when a recording can't be written, whether keystrokes are captured for sessions without a terminal, who may see a session, what is audited, or what happens to sessions left open when the control server stops.

## What was done

Gateway sessions are recorded by `internal/recording` through a narrow hook in the gateway (`gateway.Tap`), which sees each session channel's requests before they are forwarded and its data both ways. Each shell, command or subsystem is a session with its own row and recording, named `<data_dir>/recordings/YYYY/MM/DD/<recording id>.cast` (UTC, mode 0600). Writes go through a 64KiB buffer flushed when full and at least once a second (on the injected clock), and the file is flushed, fsynced and closed when the session ends; its size and SHA-256 are stored. Markers say when the session started and how it ended. The policy comes from the server's template version when the session starts. Keystrokes are captured only for sessions with a PTY under `output_input`.

Recording fails closed: when the file can't be created the request is refused with `tidepool: <reason>` and exit status 1 and audited as a failed `session.start`; when a write or fsync fails mid-session the session ends with that message, what was written is kept and fsynced, and the recording is marked incomplete (a new `recordings.incomplete` column). At startup, `Recover` closes sessions a stopped server left open with `server_restart`, cuts each recording to its last whole line, fsyncs it and marks it incomplete.

The sftp subsystem and exec sessions running `scp`, `sftp-server` or `rsync --server` are metadata only, with no recording whatever the policy: the command, byte counts and exit status. Per-file names and sizes are #169.

Migration 0016 adds `sessions` and `recordings` with columns beyond §10.1: `seq` for paging, `target_name`, `command`, `pty`, `exit_status` and `incomplete`. The `recording_text` FTS5 table is left for search (§7.30.1), and archive, export, legal hold, live view, the disk reserve and per-template retention (#120) are left to their issues; the recording row already stores the global retention values that applied when the session started.

The API has `GET /api/sessions` (filters `server` and `user`, cursor paging), `GET /api/sessions/{id}` and `GET /api/recordings/{id}.cast`. A session's user, its server's owner and admins see it, with tokens limited as for servers; others get `404`. A recording still recording, or not on disk, answers `409`. `session.start` and `session.end` are audited and posted to the activity feed. The session player at `/sessions/{id}` plays the recording with the vendored asciinema-player under its own Content-Security-Policy (`'wasm-unsafe-eval'` and inline styles), in colors resolved from the theme's terminal tokens, and has Download .cast; a server's page lists its 10 latest sessions. asciinema-player shows only markers before the last event, so the end marker is in the file but not on the timeline.

PRD sections updated: §7.11.4, §7.15.1, §7.15.2, §7.15.3, §10.1, §10.2, §13.4 and §14.4.

## Why

The user decided (2026-12-18) that recording fails closed, refusing a session whose recording can't start and ending one whose recording fails, and that file transfers stay metadata only for now, with per-file details in #169. The lead accepted the rest as proposed: who sees a session follows the servers' rules until the permission sets of §7.30.2, keystrokes are captured only with a terminal because a command's input is usually piped data rather than typing, the new columns, auditing the start and end, and closing sessions left open at startup.
