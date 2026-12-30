# #460 check the gateway's way in before every sshd reload

## What the PRD said

§7.35.4 had the agent reload a closed host's sshd when its files changed since, unless that would keep the gateway out. Only one of the agent's reloads kept to that. The one for an earlier reload that wasn't confirmed, the one after an interrupted edit and the one that puts the trust in the SSH CA back had sshd read whatever its files said by then. An `AllowUsers` line that an admin was still working on could lock the gateway out of a closed host, and a `PasswordAuthentication yes` could open passwords. The PRD also had the agent open a host again when the gateway couldn't log in after a closing that wasn't confirmed.

## What was done

Every reload of a registered host's sshd goes through one check, `keepsClosed`. On a closed host it refuses settings that would keep the gateway out, that open another way in, or that the agent can't judge. The agent's own lines go back into the files all the same. The refusal is `gateway_only`'s error, `ca_trust` stays `ok`, and the API, the page and `tidepool hosts show` also show it beside another problem while the host is closed. A closing that isn't finished stays so until a reload has passed the check. Opening and deregistering skip the check. Lines for certificate names that are another host's, as from an earlier registration, are replaced at once, since the check would refuse them forever. That needs an sshd that the agent can reload safely, and is #466 otherwise. Other messages that ask for a reload by hand say to fix what `gateway_only`'s error says first. The settings also have to have sshd listen on 127.0.0.1:22, where the gateway comes in; any address with port 22 was enough before, also for closing a host. PRD §7.35.1, §7.35.3 and §7.35.4 say so.

The agent's supervisor keeps a server's sshd running, and tells it again when it may not have read its settings. It no longer runs on a registered host, where it could have done that without the check.

In these states a closed host is worse off than before, until an admin acts:

- sshd has read a setting that keeps the gateway out, or files without the trust in the CA, and the files now hold another one that opens a way in or that the agent can't judge. The agent had sshd read them, which let the gateway in and could open passwords. Now the gateway stays out until the setting is fixed.
- The closing isn't finished, and the settings are as above or open another way in. The agent opened the host. Now it stays closed.
- sshd has nothing left on port 22. The agent had it reload and get the port back. Now somebody reloads it by hand.
- The control server was rolled back to one without names for certificates while a setting that opens another way in is unread. The names' command stays in the sshd that runs, so the gateway stays out until the setting is fixed.
- sshd has read files without the trust in the CA, and the agent can't see it or tell its options, as with `PrivateTmp`, `-f` or odd options. The agent had it reload. Now somebody reloads it by hand, and the error stays until sshd runs so that the agent recognizes it. The agent never closed such a host itself, and already reported that `gateway_only` wasn't in force.

A profile with `direct_allowed` opens the host in all of them. sshd then reads its settings as they are.

A closed host whose files no longer hold the agent's closing lines counts as open, so its sshd is still reloaded without the check. That is #462.

## Why

The user decided to refuse both kinds of settings, those that keep the gateway out and those that open another way in, also after a reload that wasn't confirmed. They decided that the agent doesn't recover a locked-out host by itself, since for that it would have to know what sshd has read, and an admin can fix the setting or use `direct_allowed`, which needs no SSH. The refusal isn't `ca_trust`'s error because the control server then tells the agent to change nothing, and the agent's own lines wouldn't go back. They accepted a reload by hand for an sshd without port 22 and for one that the agent can't judge, as long as the docs say so.
