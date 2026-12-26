# #376 One start on a session channel

## What the PRD said

§7.11.4 didn't say what happens when a client asks for a second shell, command or subsystem on a session channel. The SSH protocol (RFC 4254, section 6.5) lets only one of them succeed, so a client may try another one after the server refused the first.

## What was done

The gateway passes on the first such request alone, and refuses any other, also when the server refused the first one.

The close of a client's channel waits up to a second for the input that came before it to reach a command that has started.

PuTTY's `psftp` and `pscp`, and WinSCP and FileZilla, which are built on PuTTY's code, depend on a second try: when the server has no `sftp` subsystem they ask for a command or a shell on the same channel. Through the gateway they need the server's `sftp` subsystem.

PRD section updated: §7.11.4.

## Why

The session's row, its audit entry and the live view go by the first request, so what ran after a refused one was recorded under another name, and a shell didn't show in the live view. Following the second request instead would mean starting the recording again for a session that has one already, for a fallback that only servers without `sftp` need.
