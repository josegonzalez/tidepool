# #288 reserve a guest's noted subordinate uid ranges

## What the PRD said

Ending a guest's account removed its lines from `/etc/subuid` and `/etc/subgid` and noted their uids in the account's file for good, so nothing kept `useradd` from giving a noted range to another account, whose processes the next end or sweep then killed. The two files were edited without a lock. Guest requests and the sweep held one lock on the server from start to end.

## What was done

While a range is noted, both files hold a line for it under `!tidepool,<login>`. The ranges are noted first, and then one write per file swaps the account's lines for the reservation. Making and ending the account and the sweep when a tunnel opens each bring the reservation in line with the account's file, so a crash or a failed end is made good by the next. Once an end finishes clean, the ranges leave the account's file and then the reservation goes. The files are edited under `/etc/.pwd.lock`, `/etc/subuid.lock` and `/etc/subgid.lock`, in the order `useradd` takes them, for at most 5 seconds of waiting in all, since the server's other guests wait meanwhile. Only a lock file whose process is dead is removed, or one with the agent's own pid from before a crash. A file written anew keeps its mode, owner and SELinux label. An end that can't get the locks notes the ranges without them, since the kill helper refuses a uid that isn't noted, kills every process under them, fails and is tried again; the account's own lines still keep the ranges from `useradd` then. In the agent one caller at a time holds `/etc/.pwd.lock`, since closing any descriptor of it in the process drops the lock.

`/etc/subgid` reserves the uid ranges, as `/etc/subuid` does. Processes are killed by their uid, so gid ranges are neither noted nor reserved: where the ones root gave the guest differ from their uid ranges, their lines are removed and `useradd` may give them out again at once.

That a new account's ranges are still to be removed is written in its file, as a line `take`, before `useradd` runs, and cleared once they are. When the server's owner removes an account whose end failed, the noted ranges alone are killed and then freed, never its old uid. A `/proc` that can't be listed no longer counts as one without processes.

The kill helper's spare uid is picked once the server's lock is held. systemd gives services with `DynamicUser` uids from a range that covers 64900 to 64999, so one could still get it in the moment before the helper runs.

Each account has a lock of its own, held while it is made, ended or swept. The server's lock is taken after it, and held only while the account files are edited and for each run of the kill helper, since two helpers at once could take the same spare uid and kill each other. The PRD's "Losing access" (§7.17.1) says so.

## Why

Skipping a range that has another owner would let a guest's process that is still running in it escape. In containers of Debian 12 and 13, Ubuntu 24.04 and Fedora 43, `useradd` avoids a range listed under any name but an empty one or one that starts with `+` or `-`, whose lines it skips, and `newuidmap` maps a range only for the account whose login or uid is on the line. `useradd` refuses `!tidepool,<login>` on all four unless it is given `--badname`. The lead chose it over a name too long for any account: only root can make an account with it, on purpose, and root can hand the range out anyway.

Two limits stay:

- A range that was given to another account before this change, or that root assigns by hand while it is reserved, is still killed with the guest's.
- Once a clean end has forgotten a range, a user namespace of the guest's that another account keeps open on purpose, with no process of the guest's in it, could still map the range when the server is shared with the guest again. This wasn't tested.
