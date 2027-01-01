# #488 A closed session that its server holds open

## What the PRD said

§7.11.6 said how a session ends that the gateway ends itself. It didn't say when one ends whose user closed it. The gateway waited for the server, and sshd answers the close of a command without a terminal only once the command ended. So Ctrl-C on `ssh host sleep 600` over a shared connection left the session open for the 10 minutes.

## What was done

The gateway reads the requests of a session's channel while one of them waits for its answer, so it sees the close. Up to 512 KiB of them wait, and then no more are read until one is answered. 5 seconds after the close the session ends without the server. From then on nothing is sent or recorded, in either direction, and the recorder refuses what still comes. A request or input that was already on its way to the server when the session ended still arrives. What was still being recorded then isn't sent.

A command that ends within the 5 seconds has its exit status or signal recorded, and the end reason is `exit` or `signal`, as for any command that ended. Otherwise it is `client_closed`.

The gateway reports to the idle timer that the session closed. The agent still counts it while the user's connection is open, since sshd does, so the command goes on keeping the server awake until the connection closes.

A first session that runs the menu or a wait isn't watched until what it asked for has started. What is left of #488, such as requests that the server sends and nobody answers, is an issue of its own.

§7.11.6 is updated.

## Why

The user decided on the 5 seconds. They are what a session gets that the gateway ends at a limit, and long enough for a command that ends by itself to still give its exit status to the recording.
