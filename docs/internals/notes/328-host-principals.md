# #328 Certificates that name their host

## What the PRD said

A certificate for a registered host named exactly the granted login (§7.35.3), which is what an sshd without principals settings takes. The issue asked for a principal of the form `<login>@<host id>`.

## What was done

A certificate for a host names `tidepool:host:<host id>:<login>`, like a server's `tidepool:<server id>:<login>`. The host's sshd takes that name alone through an `AuthorizedPrincipalsCommand` that echoes it. The agent sets that up, and an admin does on an agentless host. Certificates name the plain login too until the control server has seen the host's sshd take the host's name, or while an admin has set the host's `certificate_names` to `login`.

New agentless hosts get `host`, so they refuse logins until the lines are there, with a message that names them. Hosts registered before get `login` and a warning.

An agent takes its lines out before it is replaced by the version of a control server whose plan has no name for the certificates. An agentless host's lines, and those of a host whose agent isn't running and is replaced by hand, have to be taken out by hand for such a downgrade.

A rolled-back agent may be a release that doesn't know the lines. The agent before this change already undoes a change of sshd's settings that it finds noted as unfinished, so the rollback leaves such a note rather than editing and reloading sshd itself, right after an agent crashed.

While an active agentless host has the same SSH host key pinned, the agent sets no lines. Only an admin pins such a key, so a host can't have another's lines kept out by reporting its key.

§7.11.2, §7.11.7, §7.35.1, §7.35.3, §7.35.4, §13.12 and §13.13 are updated.

## Why

The name follows the servers' so that no name of one kind can be one of the other, and a login with an `@` can't be mistaken for one that names a host.

A command needs no file for each account. Mapped logins are the host's own accounts, which come and go without the agent knowing, and one that a file was missing for would be locked out.

Both names are in the certificate, rather than both being accepted by the host, because the host is what an attacker with root elsewhere tries. While the certificate has both, a host that takes only its own name is already safe from the others' certificates.

The control server asks sshd before it leaves the plain login out, since a command that doesn't run, for example under SELinux, would lock everyone out of a closed host. sshd answers an offered certificate before it asks for a signature, so the check logs nobody in.

The user decided that new agentless hosts take `host`.
