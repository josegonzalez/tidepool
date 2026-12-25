# #317 Let agent upgrades through overlapping runs

## What the PRD said

An agent upgrade waits for a dotfiles run or a secrets refresh under way, and a request during an upgrade is refused (§7.4.1, §7.19.2, §7.20.1). A request while an upgrade waited was taken.

## What was done

While an upgrade, or the rollback of one, waits, the agent also refuses the dotfiles runs and secrets refreshes the owner asks for, and the request answers `409` that the agent is about to upgrade. §7.4.1, §7.19.2 and §7.20.1 are updated.

## Why

A dotfiles run and a refresh can overlap, so an owner who kept one of them under way at all times kept the server on its old agent. The upgrade now waits at most for what was under way when it came: 10 minutes for a dotfiles run, 2 for a refresh, or the bootstrap.
