# #276 guest kill edge cases

## What the PRD said

Ending a guest's account noted the subordinate uids taken from it in its file, and sharing with the guest again wrote the file anew with the uid alone. A round of the end was the last when `/proc` showed no process of the account or its subordinate uids. A process was only ever killed by the kill helper, which reaches the ones whose real or saved uid is the account's.

## What was done

The file keeps its subordinate ranges when the account is made again. For an account with ranges noted, a round isn't the last when any process was listed in `/proc` and gone before its uids were read, or when a zombie under one of the ranges is new since the round before. A process that holds one of the account's uids only as its effective or filesystem uid is killed by its pid, as root, through a pidfd with its uids read again once it is held; init, the agent and any process that holds root's uid are never killed this way. The PRD's "Losing access" (§7.17.1) says so.

## Why

A process under a subordinate uid that forks and exits without end, each time under another uid, was missed by 111 of 500 readings of `/proc` in a Linux container, and each of those had listed a process that was gone before its uids were read. Where the container's init is slow to reap, the process showed as a new zombie instead. Such an account's end fails and is tried again rather than counting as done. Looking for user namespaces the account owns, as the issue suggested, reads the same `/proc` entries and misses the same process. On a server where processes end all the time a round may see one of another account, so an end can take more rounds there; only accounts the server's owner gave subordinate uids are affected.

A process under the account's effective uid with root as its real or saved uid is left alone, as before: it is a daemon of root's acting for the user, as sshd does, and a guest's process can't get root's uid. The end waits for it to give the uid up.
