# #324 One stalled machine delays a cut-off

## What the PRD said

§7.11 said connections end at once when their user's access changes. It didn't say what happens when a server or host doesn't take part in the close.

## What was done

A connection the gateway closes is cut off first: from then on nothing opens on it and no data, request or joiner's input passes, whether or not its way to the machine has closed. Each connection is then closed in a goroutine of its own, so neither the other connections nor the change that caused it waits. A stopping gateway closes its connections the same way and waits for them all.

What a session on a host is told, and the second its client has to read it, count from the cut and not from when the host's side has closed.

A session that the cut dropped output or input of gets no exit status, and none is recorded: the command itself may have ended well, but what its client has of it isn't whole. One that passed in full keeps its status. What the machine asks for or opens after the cut doesn't reach the user.

The way to the machine closes apart from the user's side. A ProxyJump's side is a channel of another connection, which is closed only once the client answered: one that reads nothing, or reads and never answers, holds it for as long as it likes. When the channel isn't fully closed 10 seconds (`RefusalTimeout`) after its close began, the connection it came through closes too, with any other ProxyJump on it. When that is a ProxyJump itself, its own client gets the same 10 seconds. A machine that stalled can take as long to close its side, which is not the client's doing, so that is not a reason to (#354).

§7.11.1 of the PRD was updated.

## Why

Closing a stream sends a frame, and when the agent has stopped reading its tunnel that waits for the tunnel's write timeout of 10 seconds. A user with root on one machine could stall its agent, and keep their connections to others, and other users' in the same change, for that long each.
