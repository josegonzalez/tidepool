# #482 Requests before the end of the input

## What the PRD said

§7.11.4 said that what a client sent before it closed its channel still reaches a command that has started, for at most a second. It said nothing of the order in which a session's requests and the end of its input reach the server. The end of the output was passed on with the exit status, or a second after the output ended.

## What was done

The end of a session's input is passed on after the requests that came before it and that the gateway forwards, such as a signal. It waits for them for at most a second, so a server that doesn't answer a request can't hold it up for good. After that second, a request can still come too late for a command that ends with its input.

The gateway waits until a request that wants an answer is answered, since the SSH library doesn't tell when it was sent. It can't see the exact order on the wire either: a request sent just after the end of the input may be waited for too.

A command keeps a full second for its exit status after its input ended. So when the input is over before the second after the output's end is, that second starts once the server was told of it. The end of the output of a command that runs on comes that much later, at most 4 seconds after the output ended where it was 1: up to 1 until the input ends, up to 2 to tell the server, and 1 for the status. Telling the server takes no time unless a request before it isn't answered, which it waits for at most a second, or the write blocks, which it is given the rest of the 2 seconds for. A cap on the whole would take more code for a rare case.

A read-write joiner's keys are refused from the moment the owner's input is over, as §7.17.2 says, and not only once the server was told.

§7.11.4 of the PRD was updated.

## Why

sshd keeps the order: a signal that a client sends before it ends its input always reaches the command. The gateway relays requests and input apart, so the end of the input could come first, and a command that ended with it never got the signal.
