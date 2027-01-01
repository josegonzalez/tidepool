# #439 What a reviewer sees of commands and remote forwards

## What the PRD said

§7.23 said that the commands' tables leave out control characters and those that change the direction of text. Nothing said how the pages show a command, a path or a reason that has such characters.

§7.35.7 said that a remote forward under break-glass has a session row, and not what the row says about the host's answer.

## What was done

Pages and commands show each character that can't be seen as an escape, such as `\u202e`. The rules are in the new §7.15.4. One package, `internal/visible`, has them: templates write `{{shown .Field}}`, or `{{named .Field}}` for a name, and the commands' tables do it for every cell. What is stored, the API, `--json` and exports are as before.

The question before breaking the glass sent the cleaned reason on, so what was stored wasn't what the user typed. It sends the typed one now.

Job lines in the activity feed are stored with the start of the command as it was typed, cut at a character. Before, runs of spaces and tabs became one space there and in `jobs list`.

The line of a break-glass use in the feed quoted the reason first and cut the line then, which could end it within an escape. It now shortens the reason and the token's name before it quotes them, by the same rules as everything else, so words with joiners stay readable and a run of spaces is escaped there too.

Names of groups and permission sets may have spaces inside, any number of them, so two could look the same. Pages escape every space of a name after the first in a row, and the commands those after 16. The other values that are printed as they are can't have any spaces or hidden characters, and `TestPlainValues` in each package that checks such a value says so.

The row of a request for a remote forward has what the host answered and the port that it granted, in `forward_answer` and `forward_port`. The pages and `access show-review` say it where other sessions say how long they took, and the API has it as `remote_forward`. The write that ends the row takes the answer with it, so nothing waits for longer than before, and a write that fails leaves the row with what was known when the client asked.

PRD sections updated: §7.15.4 (new), §7.23, §7.35.7 and §10.1.

## Why

Reviews dropped such characters, so a reviewer couldn't tell that there had been any, and a line break became a space, so two commands looked like one. Words that need joiners, as in Persian, lost them. The sessions' pages showed everything raw, so a command could read in another order than it ran.

Escaping what is stored would have changed what search, scripts and the API find.

Requests for remote forwards that were granted and refused had the same row, which ended at once, so a port that still listened looked closed. The row doesn't follow the forward: a client can cancel one without wanting an answer, and a host can take two addresses for the same, so the row could say wrongly that it still runs or that it ended.

## What stays

- The row of a remote forward doesn't say when it was canceled or whether it still listens. With `grant_expiry: continue`, a port can still be open after the access ended, and the review's number of sessions that still run leaves it out.
- It repeats what the host said. On which addresses the host listens depends on its `GatewayPorts`.
- The gateway doesn't ask the host for an answer that the client didn't want, since a host that never answers would hold up the connection.
- `recordings list` shows such a row with the kind and the request's length, usually 0s, or "running" while the host hasn't answered. It doesn't show the answer.
- The server's progress log and the search within a session on its page are put together in the browser, and aren't escaped there. The log's text is cleaned of control and format characters before it is stored.
- `jobs list`, `recordings list` and the feed end what they shorten with dots, which a command can also end with. The whole command is on the job's or session's page and in `jobs show`. The jobs page says "shortened" beside the command.
- Messages about a form that was refused, and a command's error messages, are Tidepool's own sentences. Where one quotes what was typed, it does so with Go's escapes.
- Zero-width spaces in Thai or Khmer, soft hyphens and the flags of England, Scotland and Wales show escapes.
