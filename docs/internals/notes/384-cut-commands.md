# #384 Marking a command that was cut

## What the PRD said

§7.15.2 said that a session's command line is cut to 4 KiB, and nothing about telling the reader.

## What was done

A session whose command line was cut keeps its full length (`command_bytes`). The session page, the sessions page and the server's page say "Command cut: only the first 4096 of its 5000 bytes were kept" before the command. The API has the length as `command_bytes`, the recording's header too, and the CLI in its JSON output; its tables show no commands. It covers every kind of session: through the gateway, direct, in a devcontainer, and forwarded channels.

For a direct session the length is the agent's word, like the rest of the session.

The search says of such a recording that only its start is searched.

Sessions from before this have no length, so one whose command was cut isn't marked.

PRD sections updated: §7.15.2, §7.30.1, §10.1.

## Why

The server runs the whole command, so a long harmless start could hide what followed it.
