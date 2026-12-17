# #25 record UI and CLI design decisions

## What the PRD said

§14.2 put the activity feed on the left with your server cards in a column on the right. §14.3 split server detail into tabs (Progress, Sessions, Previews, Sharing, Storage, Settings) with timer bars under the header. §7.14 asked for an on-screen key bar without saying how it was laid out, and §12 didn't describe states, timers or CLI output in detail.

## What was done

§14.2 now shows your servers first with the feed below, and §14.3 is a single page with a side column for timers, details and sharing. Timers are chips rather than bars. §7.14 describes the two-row key bar, and §12 describes states, timers, mobile layouts and CLI output. `docs/internals/ui-layout.md` links the canvases and lists the rules.

## Why

The user picked these variants in Claude Design.
