# #397 Tidying up after a push that is ended early

## What the PRD said

§7.9.5 said that a final push ends the interval's push under way at once, by killing its sync worker.

## What was done

A worker that asked for the URL of its manifest or of a file to delete, and so may be using it, gets 5 seconds to finish before it is killed. Any other is killed at once, and none gets another URL once its push was ended. The same goes for a push that got nowhere for 10 minutes, but not for a final push that ran out of its own time. A worker that finishes in those seconds has pushed the home, and that push is reported.

A push also ends when its worker says too often that it gets on: more than 100 times at once and then once a second. The agent's own worker says it every 10 seconds.

A worker's error is cut to 2 KiB as the agent reads it, so the log gets no more of it than the control server does.

PRD section updated: §7.9.5.

## Why

A request that object storage gets late can undo part of the final push: an older manifest replaces the newer one, or a file it names is deleted. A file that is stored late does no harm.

What is left is a worker that is stopped, or whose request hangs, for longer than the 5 seconds. Its request would then also have to be held up for longer than the whole final push.
