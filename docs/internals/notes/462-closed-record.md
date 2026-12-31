# #462 remember that the agent closed a host

## What the PRD said

§7.35.4 had the agent check sshd's settings before it reloads a closed host's sshd. It didn't say what a closed host is when the agent's lines are gone from sshd's files. The agent took it for an open one. Its next reload could then lock the gateway out, or open passwords.

## What was done

The agent keeps a note, `sshd-closed`, once it has seen that the gateway is the only way in. While the note is there the host counts as closed, so every reload is checked. The lines go back after the checks for closing a host. PRD §7.35.4 says when the note is written and when it ends. Without it, as when the agent's state folder is lost, it is as before.

In these states a host is other than before:

- `gateway_only` doesn't apply, as on a host that isn't confirmed, and the agent's file is deleted. The agent had sshd reload, which opened the host. Now it stays closed, unless somebody has sshd read the files.
- It has `direct_allowed`, or is deregistered, after only the lines were gone. sshd stayed closed. Now it is reloaded.
- The lines go back and the gateway can't get in after that. The agent opened the host. Now it stays closed, and an admin recovers it. Going back to the earlier settings is for hosts that are closed for the first time.
- Somebody opened it by hand and sshd takes only keys. The agent can't see that. The host is shown as closed. If the CA's setting is gone too, the gateway stays out until the host is closed again, has `direct_allowed`, or sshd reads its files.

An opening also ends now where no sshd runs and systemd starts one for a login. It waited for an sshd that listens, also with the agent's lines in place.

Where systemd holds sshd's sockets, the agent knows only that sshd was told to read its files, not that it did. So it can write the note, or count an opening as finished and end the note, a moment before sshd has read them. sshd reads them right after the signal, and then the note is right. It would matter only if sshd was told and never read its files: a host that is still open would count as closed, or one that is still closed as open.

## Why

The files can't say what sshd has read. When the agent can't tell whether a host was opened, it counts as closed: the other way around, a reload could lock the gateway out. Pid files and times don't end the note, since a restart at the wrong moment or a clock that was set back would end it wrongly.
