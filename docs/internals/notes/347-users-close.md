# #347 A closed channel is the user's close

## What the PRD said

§7.15.2 lists `client_closed` and `target_closed` as reasons a session ends. It didn't say how they are told apart when closing one side ends the other, nor what is recorded for an exit status the server sends while the session is still open.

## What was done

A user who closes their channel also ends its input. The gateway passes that on, and the server's command can end by it before the gateway has heard that the channel closed. The end of an input alone doesn't mean the user left: `cat < file` ends that way and goes on to its exit status. So when the server's side ends, the gateway decides by the first thing it then sends the user, the exit status or the end of the output. A closed channel takes nothing more, so a send that fails means the user closed it first.

A server can also send an exit status early and keep the output open. When Tidepool then closes the connection, the session is recorded as `gateway_closed` with that exit status, and no longer as `exit`. One whose output had ended when the status came is recorded as `exit`, also when the server keeps the channel open after: nothing of the command is left for the close to end.
