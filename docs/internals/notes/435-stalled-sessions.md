# #435 End sessions of clients that stop reading

## What the PRD said

§7.11.6 said a session is closed at its longest with a message and exit status 1, after 5 seconds at most when the server isn't answering a request. It didn't say what happens when the client doesn't read the message. §7.12 didn't say so of direct sessions either.

## What was done

A session the gateway ends closes at the server or host first, and only then is the message written. What the user sends from then on is neither passed on nor recorded. The message, the answer to a request the user waits on, the exit status and the server's answer to the close have 5 seconds together. After that the session's slot, live view and recording end, and what is still stuck on the client goes when its channel or connection closes. Until then the channel counts against the user's channels, so stuck ones can't pile up. The rest of the connection goes on, since another session on it may be fine. A connection that goes on after its grant ended closes once its last session ended, also when that session's client is stuck.

How the command ended isn't recorded once the gateway has ended its session: closing the server's side can end the command with a status, which would hide the reason.

A port forward at its longest ends the same way. The server's stderr and the gateway's own lines no longer go to the user's stderr at the same moment, which the SSH library doesn't allow and which could garble both.

A session refused as it starts from the menu ends its recording before its user is told.

A direct session's recorder writes the agent's notices apart from what it reads, so an unread one no longer hides that the agent ended the session. Until now the session went on then, and what its user typed reached the program unrecorded. The recording ends at once. The recorder itself waits at most 5 seconds for a client to take why the session ended, after the 10 seconds that programs which don't end get, so with a stuck client it can take up to 15 seconds to go.

Connections that are closed whole, as when access to a host ends, a key is deleted, a user is disabled or the gateway stops, already closed without waiting for their clients.

The PRD's §7.11.6 and §7.12 were updated.

## Why

Access that ends closes what it gave (the user's decision), and a client chose itself whether it read. One that stopped reading kept its session at the server past every limit, for as long as its connection stayed open.

What the server sent and the client never took isn't in the recording, as before for a client that disconnects.
