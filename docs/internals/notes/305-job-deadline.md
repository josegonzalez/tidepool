# #305 A job can outlive its longest runtime

## What the PRD said

§7.31 said the control server ends a job a minute after its longest runtime when the runner on its server didn't. It didn't say what happens when the server can't be reached at that time, nor when the control server was down.

## What was done

The deadline, the command's start plus the longest runtime and a minute, now holds for as long as the job is `running`. It used to be a timer of an open session, so a job whose server's agent was kept offline had none. It is checked before the server is looked at, and the waits between sessions and a session that hangs while it opens end at it. The start and the longest runtime are stored with the job, so it holds across restarts.

A control server that starts when the deadline has passed, or is less than 90 seconds away, looks for the command's result for at most 90 seconds: the minute an agent waits at most between attempts to connect again, and 30 seconds more. A command that ended before the deadline gives the job its real result. One that still runs, ended later or can't be reached is `timed_out`, and one that was never sent isn't started. When a command ended is read from the server's clock, so a server whose clock is wrong may have a result taken as late, or a late one as in time. The owner, who has root there, can also fake it: that changes how their own job is labelled and, with keep-on-failure, keeps its server, neither of which gives them anything they couldn't get anyway.

The 90 seconds count from each start of the control server, so one that restarts more often than that keeps such a job `running`. Counting them from the first start after the deadline needs a column of its own for it, and was left out.

A job with a longest runtime under 30 seconds can end up to 30 seconds late when the runner on its server fails: its deadline is always less than 90 seconds after the control server began to follow it, so it gets the 90 seconds too.

§7.31 of the PRD was updated.

## Why

A job's owner has root on its server, so they could keep the agent's tunnel down but for a heartbeat now and then, and the job stayed `running` for as long as the template's longest lifetime and their job hours allowed. The user decided on the look for the result after a restart: a job that passed in time shouldn't show as timed out because Tidepool was down.
