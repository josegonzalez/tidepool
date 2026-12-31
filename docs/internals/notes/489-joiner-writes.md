# #489 Two people typing at once

## What the PRD said

§7.17.2 said that a read-write joiner's keys go to the server beside the owner's. It didn't say how the two are put together, or what happens to input that waits.

## What was done

The input of the owner and of each joiner is recorded and sent as one step, one write at a time. What is recorded, as far as the policy records input, is in the order it is sent. Each write stays whole. A long paste goes in several, and the other's keys can come between them.

While the server takes no input, everyone's input waits. That holds up nothing else: joiners leave or are cut off, limits and admins end the session, and the owner's input is over as soon as it ends. Input that waits counts as typed for `idle_disconnect` when it is typed.

Input is dropped, neither sent nor recorded, when a joiner leaves or loses access, the session ends or a write to the server fails while it waits. A write that has begun may finish.

§7.17.2 of the PRD was updated.

Known limits, all older than this change:

- Input is recorded before it is sent. When the connection ends in between, the last write is recorded but didn't arrive, or only in part.
- A joiner whose input already waits when the owner's input ends is told only once the write before it, or the session, ends. One who types after that is refused at once.
- A joiner on SSH whose input waits can't leave with Ctrl-] then `q`, only by closing the connection. The owner's answer to a join request waits behind ordinary input of theirs that waits.
- When the gateway ends a session whose server doesn't answer the close, the session and its recording end after 5 seconds. A session that the user closes has no such limit (#488).
- The answer to `mosh-server` (§7.13) is written to the owner's channel without a lock against the server's output. It needs a server that sends output on a channel where nothing was started.

## Why

The SSH library keeps one packet for all writes to a channel. With two at once, keys were lost or sent twice, and the server could end the owner's whole connection with `wrong packet length`. A joiner's waiting input is dropped when they leave since they may have left because their access was taken away.
