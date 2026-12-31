# #498 A gateway session that ended with a direct key

## What the PRD said

§7.12 said that taking a direct key away leaves the gateway's connections. It said how the agent finds the process that serves a connection by its socket, but not how it knows an sshd that it started itself (§7.11.3).

## What was done

The agent looks which process its new sshd is once that sshd has greeted, instead of right after it started it. When it still can't tell, it closes that connection before anything is sent on it, goes to sshd's listener, and logs why.

PRD sections updated: §7.11.3 and §7.12.

## Why

A process that just started can still have the agent's name for a moment. The agent then took it for no sshd, and handed the connection on without knowing its process and without a word in the log. When a direct key of the user's went, it ended that session as a direct one.

This was seen with OpenSSH 9.2 and 10.0, on machines without systemd, where the agent starts these sshds. With the late name forced on every start, all gateway sessions ended before the change and none after it.

Sparing every sshd below the agent would have been simpler. But where the agent is pid 1 it is also the parent of what direct logins leave, so a direct connection could have outlived its key.
