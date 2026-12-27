# #303 Direct logins to registered hosts

## What the PRD said

§7.35.4 said that a profile with `direct_allowed` gets certificates from `tidepool ssh-config` and best-effort recording of direct sessions later. It didn't say where users reach a host, what such a certificate names, how it ends when the user loses the access, or how it goes with the certificates of §7.35.3, which came after it.

## What was done

This is the first of two parts, and it is switched off: `commands.ServerCommand.hostDirect` is only set in tests. The second part records the sessions, ends open ones, adds the entries of `tidepool ssh-config`, and switches it on.

An admin sets the address on the host. The control server keeps a lease for each user, login and registered key on a host, and signs a certificate that names the lease once the host's agent has a line for it. sshd reads these lines beside the command of §7.35.3. §7.6.2, §7.35.4, §7.35.11, §10, §13.12 and §13.13 are updated.

`internal/hosts/directname` makes the certificate's name for both sides. `isNameLine` in the agent knows the new setting, so everything that takes the lines of §7.35.3 out takes it out as well.

## Why

The user decided that admins set the address, and that the name an agent reports isn't used.

A certificate can't be called back, and sshd has no list of revoked ones that changes without a file of its own. A name that is let in only while there is a line for it does that. With the user's id in the name, a certificate from before would be good again when the user gets the access back within the hour, or when they delete one of two keys. A lease's id is made anew each time.

sshd takes a certificate that either the command or the file allows. With the file alone it would refuse the gateway's certificates, so the setting is never there without the command. An agent that rolls an upgrade back takes both out. One that an operator replaces by hand with an older binary knows only the command's lines. That can't be helped from the new agent, so the PRD says it. The host's own ways in are open on such a host, but where nobody has a key or a password only its console helps, and access that ends meanwhile lives on until the certificate expires. A newer agent repairs it by itself.

With `PermitRootLogin forced-commands-only`, sshd refuses the gateway's root certificate but took a direct one, since its line has a forced command, which runs a full shell. So an account with root's uid gets no line there. The agent asks sshd for its settings for that login, and as a `Match` block can be for an address the agent doesn't know, or open root for the host's own address alone, that setting refuses root from everywhere, wherever it stands.

Ports aren't forwarded on direct logins, as nothing would record or end that, which the lead decided. Break-glass access stays with the gateway, because its sessions are always recorded in full and recording on the host is best effort.
