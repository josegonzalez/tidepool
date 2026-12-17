# #29 Activity feed and live updates

## What the PRD said

§7.24 says the home page shows "recent lifecycle events and sessions across the servers the user can see", and §14.2 adds whose-activity and kind filters and live entries. §13.11 lists `GET /api/events` (SSE) as "the activity feed for the caller". The PRD didn't say where the feed's entries come from, who sees whose activity, how long entries are kept, how many show at a time, or how a stream resumes after a reconnect. §7.25.1 had no retention key for the feed.

## What was done

The feed has its own table, `activity_events` (migration 0004), written by `internal/activity`, instead of reading `audit_events`. Each entry records its kind (`session`, `lifecycle` or `job`), action, owner, actor, target and a one-line summary. Recording an entry also publishes it on the in-process hub in `internal/events`, which carries it to the home page's live stream (`/ui/activity/stream`, an HTML fragment per entry for the htmx SSE extension) and to `GET /api/events` (JSON per entry).

Visibility follows the user's choice (option (a) of the question sent to the lead). Admins see every entry under "All". Developers see entries for servers and jobs they own plus entries they caused, and shared servers will join once sharing and groups exist. "Mine" means "I own it or I did it". A signed-in user starts on "Mine". A request nobody is signed in for sees no entries, and a missing viewer hook refuses every request. Until sign-in (#23) supplies viewers, the server passes an explicit pre-sign-in mode that shows every entry, with the Mine option disabled; #23 replaces it.

Entries are kept for `retention.activity`, a new reloadable key with a 90-day default (the user chose a config key over a fixed value), and purged at startup and hourly in batches. The feed shows 50 entries a page with "Load more". Streams keep the last 1,024 events for `Last-Event-ID` resume (or an `after` query parameter, which the page fills in from where its data ended), send a `reset` event when they can't replay, write a heartbeat comment every 25 seconds, drop a client 64 events behind or one whose writes stall for three heartbeats, end after an hour so the client reconnects and is checked again, and end on shutdown. At most 16 streams per user (per client address before sign-in) and 512 in all are open at once; more get `429` or `503`. These limits came from the PR review. §7.24, §7.25.1, §10.1 and §13.11 describe this, and `api/openapi.yaml` documents `/api/events` with an `ActivityEntry` schema.

## Why

The audit log is admin-only, records every write request and failure with request details, and has no column for whose server an entry is about, so it can't answer "Mine" or be shown to developers. Progress lines such as "setup: dotfiles done" also don't belong in it. A feed table with an owner column makes the filters plain SQL, and the same filter runs on live events in memory. Visibility and the retention key were the user's decisions; the page size follows the API's default limit (§13.1); the resume window, buffer, heartbeat and retry are defaults sized for the v1 scale (§8.2).
