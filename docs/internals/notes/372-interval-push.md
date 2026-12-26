# #372 End an interval's push before the final push

## What the PRD said

§7.9.5 gave the push before a stop or terminate 10 minutes, with the wait for a push before it. It gave a push of the interval no limit, and only an agent upgrade stopped waiting for one after 10 minutes.

## What was done

A final push ends the interval's push under way and then does its own, which finds the files already stored. While a final push is under way no other begins. The push that was ended isn't reported as a failure, as the final push's outcome is the one that counts. The same goes for the push a start makes of changes the server kept.

A push of the interval, and that push of a start, now end once they got nowhere for 10 minutes. The sync worker tells the agent about every 10 seconds that it gets on, while it reads, sends or looks through files, or reads or stores the manifest. A push that gets on has no limit.

PRD section updated: §7.9.5.

## Why

An owner can stop their sync worker with `SIGSTOP`. Tried with a real worker, the final push then waited for it until its own limit and failed, so only a forced terminate worked. A large first push that gets on could hold it up just as long.

A fixed limit would cut short that large first push again and again. Ending a push loses little in most homes, since each file it stored stays. Only the file that was being sent starts again from zero, so a final push that ends the upload of one very large file has all of it to send within its 10 minutes.

The owner can make their worker say that it gets on when it doesn't. That holds up only the pushes of their own interval: a final push ends it all the same, and an upgrade waits for it 10 minutes at most.

A killed worker's last request can still reach object storage. Would that be its manifest, and later than the final push's, it would replace it. It can also be the deletion of a file no manifest named any more, which the final push may have found still stored. The final push asks the control server and object storage several times before it stores its own manifest, so the earlier request would have to be held up for longer than all of that. An upgrade that cut a push short had the same gap.
