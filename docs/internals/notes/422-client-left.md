# #422 Previews whose client has left

## What the PRD said

§7.18.3 said that a request has no time limit, and nothing about a client that leaves. A request whose app never reads its upload and stays silent kept its place after its client had left.

## What was done

Every 15 seconds the control server asks its system about the connection of each request open through a preview, and ends the ones whose connection was reset or timed out. A client that only finished sending keeps its request, and so does one that can't be reached for a while, until the connection times out. There is no time limit.

The PRD also names two limits that aren't new: an app that answers completely with a `Content-Length` loses the rest of an upload it is still reading, and the end of a chunked answer waits for an upload that is open and idle.

PRD section updated: §7.18.3.

## Why

Nothing reads the client's connection while its upload waits for the app, so the end of the connection isn't seen there. A time limit on uploads without progress would have ended requests of clients that are still there, for example a WebSocket whose app is busy.

The system needs time to notice, as the client's last data can't be delivered. Measured with a killed client on one machine: 77 seconds on Linux and 60 on macOS when all it had written was sent, and 5 minutes 36 seconds on Linux when more was waiting. macOS still kept that connection after 9 minutes, when the measurement ended. A client that only finished sending was still there after 9 minutes on both.

On Linux it polls the connection for `POLLERR`. `SO_ERROR` also gives temporary errors there, such as "host unreachable", while the connection goes on, and `POLLHUP` alone says that both sides finished sending, when the client's last data may still wait to be read. macOS has no `POLLERR` for this and keeps temporary errors apart from `SO_ERROR`, by its kernel's source, so `SO_ERROR` stays there. The end-to-end suite runs a test with a "host unreachable" answer as root in a container.
