# #251 add tidepool ssh and mosh commands

## What the PRD said

§7.23 listed `tidepool ssh` and `tidepool mosh` among the server commands, wrapping the system `ssh` and `mosh` through the gateway, and `logs` among the job commands. Nothing said how the server is named to the gateway, what happens to extra arguments, or how exit statuses and interrupts are handled.

## What was done

The two commands are one, `tidepool connect <server>`, which runs ssh, and `tidepool connect --mosh <server>`, which runs mosh with `--ssh=ssh -p <port>` of the gateway, so the gateway's own mosh-server handles it as for `mosh <server>@gateway` (§7.13.2). The gateway's address comes from `GET /api/gateway` and is checked as `forward` checks it. A server of the caller's, by name or id, is sent to the gateway by its id, and so is a server the caller sees by id, for the gateway to allow or refuse. `<owner>+<name>` goes to the gateway as the SSH user without an API lookup, so it reaches shared servers once sharing (#71) lands, and a name that is none of the caller's servers goes as it is, for the gateway to resolve among shared servers and then follow `connect.on_missing`. `join+<session id>` is refused with a pointer to `sessions join`, and an id that isn't visible, or a terminating or terminated server, is refused before ssh runs. Only names, ids and usernames of their checked shapes reach ssh, so nothing is read as an option or expanded by ssh_config. What follows `--` goes to ssh after the destination, and with `--mosh` it is the remote command. The command exits with the client's status and, on an interrupt, ends the client and exits with 130, as `forward` does. The end-to-end suite's reconnect step now runs through `tidepool connect`. §7.23 is updated, and its `logs` now reads `jobs logs`, the command's real name.

The audit of §7.23 against `commands/` found these missing besides `ssh` and `mosh`: `login`, `recordings play`, the user's SSH key commands `keys add`, `keys list` and `keys rm` (whose `keys` group is the admins' CA key commands today), `dotfiles run` (#69), the sharing commands (#71, as `sharing add`, `remove` and `list`) and the registered host commands (M11). They are left to their own issues.

## Why

The CLI's command check (`commandtest.ValidateCommands`) refuses sibling commands as close as `ssh` and `mosh`, at the top level or in a group, and it isn't to be weakened. The user picked one `connect` command with a `--mosh` flag. ssh's arguments go after the destination, not before, because OpenSSH reads options there too and then the remote command, so both work after `--`; placing them before the destination would make a command word the destination. Sending `<owner>+<name>` and unknown names straight to the gateway keeps the gateway's own resolution, sharing and `connect.on_missing` in one place, and needs no change when sharing lands. The id for the caller's own servers names one server however it and its owner are named, as `forward` does.
