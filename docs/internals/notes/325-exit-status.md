# #325 Exit statuses lost over shared connections

## What the PRD said

§7.11.4 said shell and exec sessions are proxied, and nothing about the order of the output's end and the exit status.

## What was done

The gateway holds the end of a session's output until the exit status or signal has been passed on, or the server closed the session, for at most a second. A command that closes its output and runs on still ends it for the client, up to a second later than it did. A status that comes more than a second after the output's end can still be lost, when the client's input has ended too.

§7.11.4 of the PRD was updated.

## Why

An `ssh` that shares a connection closes its channel once its input and the output have both ended. The SSH library the gateway uses answers that close at once, after which nothing can be sent on the channel, so a status that came later was lost and `ssh` exited with 255. OpenSSH's server still sends the status then.
