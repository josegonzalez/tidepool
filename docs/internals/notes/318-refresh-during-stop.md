# #318 Refuse a secrets refresh once a stop began

## What the PRD said

A stop or terminate ends a secrets refresh before the home is pushed for the last time (§7.19.2). Nothing was said about a refresh, or a run of the dotfiles (§7.20.1), that the control server asked for while the server was running and that reaches the agent after that.

## What was done

Once a sync home's final push began, the agent refuses to start a refresh or a run of the dotfiles, and the request answers `409` that the server is stopping. It takes them again as soon as the push failed, or a minute after it succeeded. A dotfiles run already under way isn't ended, as before. §7.19.2 and §7.20.1 are updated.

## Why

What a refresh or a run writes during or after the push is missing from the pushed home, or comes into it half written. The minute is twice what the control server waits for the agent's answer. It only asks a running server's agent, so a request that comes later is for a server that runs again, and the agent needs no other sign of that, also when its answer to the push was lost.
