# #335 A process of the user's can hold up a revocation

## What the PRD said

§7.12 said that a plan that takes access away ends the account's direct sessions and connections, and that an agent that stops or upgrades itself finishes this first. It didn't say what happens when a session's recorder doesn't read what the agent writes to it, when a process of the connection's was stopped, or when the agent is killed between writing the keys and ending the connections.

## What was done

Ending the sessions waits for no recorder. The agent marks all of the account's sessions as ended, writes the message to all at once, and closes a connection that hasn't taken it after 1 second. It then ends the sshd connections. The server's lock is never held for a write.

Everything else the agent writes to a recorder has 5 seconds. A recorder that doesn't take it has its connection closed, and the session ends with `client_closed`. Notices go to all sessions at once.

The agent notes the account in `revoking.json` in its state folder before it writes the keys, and removes the note once the connections, and the sessions that wait to be resumed, have ended. Saving the ends of those sessions reads their recordings, so it happens beside the end of the connections and delays neither it nor the plan. An agent that finds the note when it starts ends the account's direct connections, and the sessions that wait to be resumed, before it serves recorders or opens its tunnel. The note holds the boot id, how long the machine had been up when each account was noted, and the time. An agent drops a note from an earlier boot, whose connections are gone, and logs that it did. For one of this boot it ends only the connections whose sshd process started before the note, or up to 10 seconds after it, as the keys are written after the note. An agent from before this change leaves the file there, so after a rollback and a later upgrade an old note would otherwise end connections that are allowed again. There is no limit to a note's age: the agent may have been down for days, and the clock may have been wrong, while the connections stayed open. When the uptime or the boot can't be told, all of the account's connections end. The held sessions are told apart by how long the machine had been up when they started, which each one keeps, and one that has none ends. A mosh session runs without sshd, so nothing else would end it. When writing the keys takes more than 5 seconds, the account is noted again.

A process of the account's that is still there 2 seconds after its `SIGTERM` gets `SIGKILL`.

Two other places waited for a process of the owner's without end, and no longer do. The home sync worker is killed with its process group when its run ends, and the agent closes its pipes then, whatever else keeps them open. The commands the agent runs as the owner, and the worker, are started in `/` rather than in the home; a command that belongs in a folder enters it itself.

A revocation reads the command line of root's processes only. A heartbeat reads only those of processes named as sshd's, waits at most a second for all of them, and leaves at most four reads waiting. While some can't be read it reports no fewer sessions than the last time all could, and at least one, since a server without sessions is stopped as idle.

A process of the user's is recognised by its uid alone. A process of root's below sshd's listener whose command line can't be read, or is empty, counts as one to end, unless it belongs to a connection through the gateway. A process of the user's with nothing above it is judged by its own start time only the first time the agent looks. One that shows later ends whenever it started, as its monitor may have been there before. A root process without a title gets up to a tenth of a second to have one first: each time sshd starts the program that serves a connection, that process has no command line for a moment, whoever logs in. One gap is left: where sshd is process 1, as in a container that runs only sshd, such a process can't be told from the listener and is left alone.

PRD sections updated: §7.12.

## Why

A recorder runs as the user, so any process of theirs can connect to the agent's socket and behave as one. One that sent output and never read filled its socket, and the agent's next answer waited for good, with the lock that ending the session needs. The key was gone, but the connections stayed, and no later plan was applied.

The 5 seconds can't cost a slow or stopped recorder its session. A recorder waits once it has 1 MiB the agent hasn't said it saved, and the agent answers every 256 KiB, so only a handful of answers of a few bytes can be unread, however long it is stopped. A test stops reading with 1 MiB sent and ten notices, and the session goes on. The message at the end of a session has only 1 second because the user's access is already gone.

The order stays sessions first, then sshd's connections, so that the user reads why the session ended and the recording says `access_revoked`. The second is the most this can cost.

A process that was stopped with `SIGSTOP` takes no `SIGTERM` until it goes on, so its connection stayed open. sshd's process runs as the user, who may stop it. `SIGKILL` works on a stopped process too. The monitor is root's, so it needs none, and ends once the user's process has.

The next agent compares a plan with the keys file, so it can't see a revocation whose keys are already written. The note tells it. Processes that are left when a revocation gives up have been sent their signals, so the note goes then too: a later agent would only end connections made since.

Go returns from starting a command only once the child has entered its folder and run the program. A home, or a folder in it, on a file system the owner serves (FUSE) can hold that up for good, and a command that hasn't started can't be killed at its limit. This was checked in a container with a stopped `bindfs`.

The uptime is read from the system's boot-time clock, which a process's start time comes from too. `/proc/uptime` would do in most places, but a container can have one of its own.

The kernel takes `/proc/<pid>/cmdline` from the process's memory. A page mapped from a stopped `bindfs` doesn't hold a read up, checked on Linux 7.3: the kernel leaves out memory that is mapped from a file. Before 5.11 Linux lets every user handle the faults of their own memory with `userfaultfd`, which can hold one up. This wasn't tested. A revocation needs only the titles of root's processes. A heartbeat counts the sessions by the titles of the users', and one that never ended would keep the agent from connecting again and so from reading its next plan.
