# #391 Long commands in direct sessions

## What the PRD said

§7.12 said how a direct session's command reaches the agent and runs, and nothing about how long it may be.

## What was done

A direct session runs a command line of up to 128 KiB. For a longer one sshd usually can't start the login shell, so the user sees sshd's own error. One that does reach the recorder is refused at once with a message that names the limit, and the agent refuses it too.

Bytes of a command that aren't valid UTF-8 run as they are, and are recorded as U+FFFD.

The recorder's first message to the agent, which holds the command, may be as long as such a command gets as JSON, where a character can take six bytes. Every other message keeps its limit of 64 KiB. The agent applies its limit on session starts before it reads that message, reads at most four of more than 64 KiB at once for an account while the others wait, and takes a long one only as a connection's first message.

§7.12 is updated.

## Why

Linux takes at most 128 KiB as one argument or variable, so sshd never hands over a longer command, and the agent sees every command that runs in full. Cutting it for the agent instead would have kept file transfers with many names from being recognized.
