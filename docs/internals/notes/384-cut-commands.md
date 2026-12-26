# #384 Marking a command that was cut

## What the PRD said

§7.15.2 said that a session's command line is cut to 4 KiB, and nothing about telling the reader.

## What was done

A session whose command line was cut keeps its full length (`command_bytes`). The session page, the sessions page and the server's page say "Command cut: only its start was kept, of 5000 bytes in all" before the command. The API has the length as `command_bytes`, the recording's header too, and the CLI in its JSON output; its tables show no commands. It covers every kind of session: through the gateway, direct, in a devcontainer, and forwarded channels.

For a direct session the length is the agent's word, like the rest of the session.

The search says of such a recording that only its start is searched.

The same goes for the text index: it takes the command as it was written, with control characters as spaces. It read the command as a terminal reads output before, so an escape sequence could hide text from the search.

A byte that isn't UTF-8 is kept as U+FFFD. Such bytes were left out before, which could leave nothing of a command.

A session whose command was cut is never listed as a file transfer from the kept start alone, as `scp -f <a long path>; something else` looks like one. The recorder itself still decides from the whole command, and the agent sends what it decided with a direct session whose command was cut, so an scp made long with repeated options keeps its file list. For an agent that lists files without saying so, the session becomes an scp when it ends, as that is the only command whose files are listed. A direct session with a cut command and no recording says that it may have been a transfer.

The audit entry of a mosh command the gateway refused keeps 128 bytes of it, and now has the full length too (`command_bytes`) when that isn't all.

A control server that was rolled back refuses a direct session's report with the length or the protocol, so the agent sends it once more without them.

Sessions from before this have no length, so one whose command was cut isn't marked. Neither is one of an agent that hasn't upgraded yet, which cuts the command without saying so.

PRD sections updated: §7.12, §7.13.2, §7.15.2, §7.30.1, §10.1, §13.12.

## Why

The server runs the whole command, so a long harmless start could hide what followed it.
