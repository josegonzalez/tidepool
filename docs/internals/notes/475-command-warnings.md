# #475 keep warnings out of other commands' output

## What the PRD said

§7.35.3 has the agent ask `getent`, `id` and the host's sudos about an account. It didn't say what counts as their answer.

## What was done

Where the agent takes apart what `getent`, `id`, `sudo -V`, `systemctl`, `docker` and `atq` print, only standard output counts, as for `sshd -T` since #473. For `docker` that holds where the agent follows a devcontainer, not yet for the `docker inspect` it runs as the owner when it sets one up (#509). A warning beside an answer is dropped, and not logged, since many of these commands run again and again. When one of the account checks fails, its error has standard output and then standard error. Other callers show as much of a failure as before, which for some is nothing.

`id -Gn` and `sudo -V` that succeed without an answer count as failed: without the groups or the kind of sudo, an account could keep rights that Tidepool didn't give it. A line of `atq` is a job only when it starts with a number.

`sudo -l` is still read with both streams together, also when it is asked with a terminal. Its refusals come on either, and the agent looks for their words.

## Why

On a host whose `/etc/ld.so.preload` names a library that is gone, every command that loads libraries says so on standard error and still succeeds. The agent took the words for groups, so no new account could be made there. A module for accounts that prints a warning without a line break also hid a directory's entry, and with it that the account has root's uid. Classic sudo also warns of a broken file in `/etc/sudoers.d` or a host name it can't look up, and docker of a broken `config.json`. This was tried on Debian 13, Ubuntu 26.04 and Alpine 3.25, and with systemd 257. Directory clients such as sssd weren't tried.
