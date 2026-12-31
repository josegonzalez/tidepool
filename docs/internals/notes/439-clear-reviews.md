# #439 What a reviewer sees of commands

## What the PRD said

§7.23 said that the commands' tables leave out control characters and those that change the direction of text. Nothing said how the pages show a command, a path or a reason that has such characters.

## What was done

Pages and commands show each character that can't be seen as an escape, such as `\u202e`. The rules are in the new §7.15.4. One package, `internal/visible`, has them: templates write `{{shown .Field}}`, or `{{named .Field}}` for a name, and the commands' tables do it for every cell. What is stored, the API, `--json` and exports are as before.

The question before breaking the glass sent the cleaned reason on, so what was stored wasn't what the user typed. It sends the typed one now.

Job lines in the activity feed are stored with the start of the command as it was typed, cut at a character. Before, runs of spaces and tabs became one space there and in `jobs list`.

The line of a break-glass use in the feed quoted the reason first and cut the line then, which could end it within an escape. It now shortens the reason and the token's name before it quotes them, by the same rules as everything else, so words with joiners stay readable and a run of spaces is escaped there too.

Names of groups and permission sets may have spaces inside, any number of them, so two could look the same. Pages escape every space of a name after the first in a row, and the commands those after 16. The other values that are printed as they are can't have any spaces or hidden characters, and `TestPlainValues` in each package that checks such a value says so.

Whether the host granted a remote forward, the other point of #439, isn't part of this.

PRD sections updated: §7.15.4 (new) and §7.23.

## Why

Reviews dropped such characters, so a reviewer couldn't tell that there had been any, and a line break became a space, so two commands looked like one. Words that need joiners, as in Persian, lost them. The sessions' pages showed everything raw, so a command could read in another order than it ran.

Escaping what is stored would have changed what search, scripts and the API find.

## What stays

- The server's progress log and the search within a session on its page are put together in the browser, and aren't escaped there. The log's text is cleaned of control and format characters before it is stored.
- `jobs list`, `recordings list` and the feed end what they shorten with dots, which a command can also end with. The whole command is on the job's or session's page and in `jobs show`. The jobs page says "shortened" beside the command.
- Messages about a form that was refused, and a command's error messages, are Tidepool's own sentences. Where one quotes what was typed, it does so with Go's escapes.
- Zero-width spaces in Thai or Khmer, soft hyphens and the flags of England, Scotland and Wales show escapes.
