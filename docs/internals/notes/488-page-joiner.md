# #488 A joiner who is gone while their input waits

## What the PRD said

§7.17.2 said that a joiner's input that waits for its turn is dropped when they leave. On the page that wasn't so in every case. While a message waited, the page read no further, so it didn't see that the browser had left. Once the server took input again, all that the browser had sent before went to the server first. The wait itself ended only when the turn came.

## What was done

The page goes on reading the browser while its input waits, so it sees at once that it left. It gives the session one message at a time and keeps at most 4 MiB, which counts the one that waits for its turn or is being sent. A browser that sends more is closed.

Whether a joiner is gone is decided in one place, when their turn has come and before anything is recorded (`send` in `internal/gateway/tap.go`). A joiner is gone when they left or lost their access, when their page or connection ended, or when the owner's input ended. The first ones also end the wait for the turn.

What happens to a message of theirs, by where it is when they are gone:

| The message | Recorded | Sent | Its room | Its goroutine |
| --- | --- | --- | --- | --- |
| Waits on the page | No | No | Goes with the page | Has none yet |
| Waits for its turn | No | No | Goes with the page | Ends at once |
| Has its turn, nothing recorded yet | No | No | Goes with the page | Ends, and gives the turn on |
| Is being recorded | Yes | Yes | Goes with the page | Ends once it is sent |
| Is being sent | Yes | Yes, maybe in part when the session ends | Goes with the page | Ends once the server takes it or the session's channel closes |

While the joiner is there, a message keeps its room until it was sent.

The others who are concerned:

- **A joiner through the gateway** waits for the same turn, and the same holds. The gateway reads nothing more from them while a message waits, so only the end of their connection or the loss of their access is seen then, not Ctrl-] then `q`.
- **The owner's input** never gives up its turn. It is refused only when the session ends or the connection is cut off.
- **A joiner who only reads** has their messages dropped as they come. Nothing of theirs waits.
- **The owner's input ends** while a joiner's message waits: it is refused once its turn comes, and the joiner is told then.
- **The session ends or the gateway stops**: the joiners leave, so what waits is given up as in the second row. What is being recorded at that moment isn't sent, as §7.11.6 says for the owner's.

§7.17.2 and §13.6 of the PRD were updated.

The owner's own page reads its browser as the joiner's did before. That is #521, which can use the same `sender` (`internal/terminal/live.go`).

## Why

What a joiner typed may not reach a server after they left, since they may have left because their access was taken away. The limit is the one that holds for what an owner types while their session opens.
