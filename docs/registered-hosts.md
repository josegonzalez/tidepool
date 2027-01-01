# Registered hosts

## Enrolling a host

Every host has a host profile, which says how people log in to it and what is recorded; an admin makes the first one in the web UI under Admin, Host profiles, or with `tidepool host-profiles create`.

`tidepool hosts enroll-token --profile <profile>` prints a join token, the CA certificate and the command to run. Save the certificate on the host and run the command there as root:

```bash
tidepool agent enroll --agent-url https://tidepool.example.com:8443 --ca-file tidepool-ca.pem
```

"Enroll host" on the web UI's Hosts page makes a token too, and shows the certificate and the command. Users whose permission sets have `enroll_hosts` see there which profiles and labels they may use.

The command asks for the token, enrolls the host and then runs as its agent. Run the same command from a service unit afterwards: an enrolled host needs no token. To enroll without a terminal, put the token in a file that only root can read and pass `--token-file`.

A host's name can't be shaped like an id, 26 of `a-z` and `2-7`. If a machine's hostname is, give another with `--name`.

If the host lost its state directory, enroll it again with a token from `tidepool hosts enroll-token --host <host>`, which keeps its name, profile and labels.

The agent refuses to run from a state directory copied from another machine, which it tells by `/etc/machine-id`. A clone that keeps the same machine id isn't detected.

The agent sets `TrustedUserCAKeys` in the host's sshd, has it take only certificates made for this host (see [Certificates for one host only](#certificates-for-one-host-only)), and exempts 127.0.0.1 from sshd's penalties for failed logins, which would otherwise keep the gateway out. That, and what it sets to close the host, is described in [Making the gateway the only way in](#making-the-gateway-the-only-way-in). sshd takes a single file of CA keys, so on a host that already has one the agent changes nothing, and logs and reports which file it found. `tidepool hosts show <host>` says whether the host's sshd follows Tidepool's CA, and tells admins what keeps it from doing so. To let Tidepool in, add the keys in `/etc/ssh/tidepool_user_ca.pub` to that file. The agent doesn't follow a rotation of Tidepool's CA in a file of yours, so update the keys there when you rotate it.

After it sets `TrustedUserCAKeys`, the agent has the running sshd reload. If it can't be sure which process that is, it reloads nothing, and `tidepool hosts show` says that it didn't see an sshd it could be sure of. The setting stays in place, and the agent looks again every 5 minutes. Reloading sshd by hand may not clear this message, because the agent may not see that you did. sshd reads its settings then, so check first with `sshd -t` that it takes them, and that they still let you and the gateway in. On a host that only takes the gateway's logins (see [below](#making-the-gateway-the-only-way-in)), it shows with that setting's error, and the CA trust can be `ok` while the agent doesn't know that sshd has read its settings. It clears once sshd runs in a way the agent recognizes, which is one of these:

- as the systemd unit `ssh.service` or `sshd.service`, or through `ssh.socket` or `sshd.socket`;
- on its own, with the settings in `/etc/ssh/sshd_config`, as the only sshd on the ports they name. If there is none on those, as with a port given by `-p`, its pid must be in `/run/sshd.pid` or `/var/run/sshd.pid`, so don't set `PidFile none`. It must be started with a normal environment, such as one with a `PATH`: with an almost empty one its process title is cut short, and the agent can't read its options from it.

The agent doesn't reload an sshd on a port that ordinary users may bind, because sshd closes its port while it starts over. A user who takes the port in that moment would leave the host without sshd. Users may bind ports from `net.ipv4.ip_unprivileged_port_start` on, which is 1024 on most systems and 0 in Docker containers. `tidepool hosts show` then asks you to reload sshd yourself. Check its settings first in the same way. Do it when no user could take the port, or raise that limit above the port first, and check that sshd still runs. The agent notices the reload within 5 minutes and clears the message. On a closed host the message shows with `gateway_only`'s error. An sshd that starts over after the setting was put in place counts as well. An sshd whose socket systemd holds, as with `ssh.socket`, isn't affected, since systemd keeps the port.

When another process takes one of sshd's addresses during a reload, `tidepool hosts show` names the address. A login there may reach that process and not sshd. Find it with `ss -ltnp` and end it, and the agent has sshd listen there again. If the machine itself no longer has the address, as with a VPN that is down, the message says so. The agent has sshd listen there again when the address is back, or you can take it out of sshd's settings. On a closed host the address shows with `gateway_only`'s error first, and with the CA trust within 5 minutes. If sshd has no address left on port 22 there, the agent doesn't reload it: end the process, check the settings, and reload sshd yourself.

A systemd unit of another name works only without a mount namespace of its own, which settings such as `PrivateTmp=yes` make, and without a socket unit. The agent doesn't recognize an sshd that runs with `-f` and another file.

On a closed host the agent also doesn't reload `ssh.service` or `sshd.service` when it has a mount namespace of its own, or an sshd that runs with `-f` or with options the agent can't tell, since it can't check what that sshd would read. Reload it by hand after its settings change, once they [let the gateway in](#making-the-gateway-the-only-way-in). The message stays until sshd runs in the host's own mount namespace and without those options.

When only a `Match` block names a file of yours, the block's setting wins for the logins it matches, so Tidepool's certificates wouldn't work for them. The agent changes nothing then either. Add Tidepool's keys to your file, and set Tidepool's file for all other logins yourself, above the first `Match` block of `/etc/ssh/sshd_config`:

```text
TrustedUserCAKeys /etc/ssh/tidepool_user_ca.pub

Match User deploy
  TrustedUserCAKeys /etc/ssh/corp_ca.pub
```

Then reload sshd. The agent keeps `/etc/ssh/tidepool_user_ca.pub` up to date, and `tidepool hosts show` says that sshd follows Tidepool's CA, except for the logins of the block. A retired key keeps counting for those until you take it out of your file. If they don't need your own CA, remove the block's setting instead and the agent does the rest.

## Connecting

`ssh deploy+db-1@<gateway>` connects to the host `db-1` as its account `deploy`. `ssh db-1@<gateway>` uses the only login you have there, or asks which when you have several. scp, sftp, mosh, `ssh -J <gateway> deploy@db-1` and `tidepool connect deploy+db-1` work too, and `ssh <gateway>` lists the hosts you have a login on. A server of yours with the same name comes first; the form with a login, or the host's id, then names the host. A server that someone shares with you never takes the name of a host an admin named: `db-1` and `<owner>+db-1` reach the host while you can see it, and the server's id reaches the server. When a user other than an admin enrolled the host, and so named it, the gateway refuses a name that both have and says how to reach each by its id. The menu shows the id when that is the case, and `tidepool connect <owner>+db-1` uses it.

The web UI's Hosts page lists the hosts you can see, with your logins on each. Search it by name or label. A host's page has the `ssh` command for each of your logins, and Connect opens a terminal, at `https://<tidepool>/hosts/<host id>/terminal`. It connects as your only login there, or asks which when you have several, and admins can name any account but one Tidepool made for someone else. `?login=deploy` picks the login, so you can bookmark it. When you don't come from the Hosts pages, such as from a bookmark or right after signing in, the page shows the host and the login first and connects once you click Connect. Such a session is recorded and ends like one over SSH.

WinSCP, FileZilla and PuTTY's `psftp` and `pscp` need the host's sshd to have the `sftp` subsystem. Without it they try a shell or another command on the same session, which the gateway refuses.

`ssh -L 2222:db-1:22 web@<gateway>` forwards to the machine that `web` calls `db-1`, not to the registered host. On a connection to a server, only a name with a login, as in `deploy+db-1`, reaches the host.

An admin grants logins in permission sets, on the hosts whose labels match:

```yaml
host_logins:
  - labels: { env: prod }
    logins: [deploy]
```

These accounts must exist on the host. Admins can use any account they name, `root` included. A connection ends as soon as its user loses the login, or the host's label, profile or address changes in a way that no longer allows it. It also ends when more is to be recorded than one of its open sessions records, because the profile changed or the user [broke the glass](#breaking-glass) for sudo. The sessions are told why.

The host's profile sets how sessions are recorded (all output and input by default), how long they last and how long recordings are kept. While a profile has problems, nobody connects to its hosts.

The gateway connects only to a host whose SSH host key Tidepool has pinned, as described under [Host keys](#host-keys).

All connections to a host with an agent share one tunnel, which has room for 56 at once, web terminals, mosh and `ssh -J` included. One user can have up to 20. Once 40 are open, only users with fewer than 4 connections to that host get another. The gateway then tells the others that the host has too many connections open. The same goes for servers, where previews and forwards into a devcontainer take from the same 56 and stop at 40 too, public previews at 32.

An agentless host also needs the SSH CA's public keys, which `tidepool keys list` prints, in a file that `TrustedUserCAKeys` names in its `sshd_config`, and two lines that `tidepool hosts add` prints, see [Certificates for one host only](#certificates-for-one-host-only). When the gateway says that a host didn't accept a login, check that file, those lines, that there are none with the id of an earlier registration (sshd reads the first ones only), and that the account exists and may log in. Its address can't be a loopback, link-local, multicast or cloud metadata address. The gateway checks the address a name resolves to each time it connects.

From OpenSSH 9.8 on, sshd turns an address away for a while after a few failed logins from it, or after connections that never log in. All users of an agentless host share the address the gateway comes from, so one user's failures can keep everyone out. When the gateway says that the host's sshd takes no new connections right now, exempt that address in the host's `sshd_config` and reload sshd:

```text
PerSourcePenaltyExemptList 192.0.2.10/32
```

Use the address the host sees, which sshd's log shows for the gateway's logins: the control server's, that of the NAT in front of it, or a relay's. Older versions of sshd don't know the option and refuse to start with it; `sshd -T -f /dev/null | grep -i persourcepenaltyexemptlist` prints a line when yours does. Logins from that address are then no longer slowed down, so list it only when nobody else can log in from there. `MaxStartups` and `PerSourceMaxStartups` limit how many connections may log in at once, and can turn the gateway away in the same way.

A profile with `standing_access: false` lets nobody in by these rules alone, not even an admin: each login there needs a grant for a limited time. See [Asking for access](#asking-for-access) for how to get one. When a grant is about to end, its sessions are told 5 minutes and 1 minute before. The profile's `grant_expiry` then decides. With `end`, the default, the connection closes. With `continue`, what is open goes on, but nothing new can be opened, and the connection closes with the last session or forward on it. Connections to an account that had sudo close either way when the grant for it ends, also those opened before it got sudo, since a root shell would otherwise stay open.

### Certificates for one host only

All your hosts trust the same CA. The gateway's certificates therefore name the host they are for, and a host's sshd should take only its own. Otherwise someone who is root on one host may be able to pass a login of the gateway's on to another.

A host with an agent is set up by the agent. The control server checks with the host's sshd that it works before it relies on it. `tidepool hosts show <host>` says under `Certificates` whether it does, and tells admins what is in the way. The agent leaves a host alone that has `AuthorizedPrincipalsFile` or `AuthorizedPrincipalsCommand` settings of its own, or another CA in a `Match` block. Add the names that start with `tidepool:host:<host id>:`, followed by the login, to those your sshd allows, and then run `tidepool hosts edit <host> --certificate-names host`. Tidepool refuses that for a host whose agent has set the lines already: it adds nothing, and the host would refuse every login if the agent ever took them out. If a host with an agent refuses logins because of it, run `tidepool hosts edit <host> --certificate-names login`.

If the machine was registered before, its sshd may still have the old registration's lines, which keep the gateway out. The agent replaces them. Where it [can't reload sshd safely](#enrolling-a-host), they stay, because you have to reload sshd by hand either way. `tidepool hosts show <host>` then names them and the files they are in. To let the gateway in:

1. Keep a session open that doesn't go through Tidepool, or use the console.
2. Take the lines out of each file that is named. Keep `AuthorizedPrincipalsCommandUser nobody` if an `AuthorizedPrincipalsCommand` that stays has no user of its own, or sshd won't start. If you have set `--certificate-names host`, put the lines there that `tidepool hosts show` lists for this host.
3. Check with `sshd -t` that sshd takes its settings, and check that they still let you and the gateway in.
4. Reload sshd. A reload or a restart before you have taken the lines out doesn't help.

An `AuthorizedPrincipalsCommand none` before Tidepool's lines, or an option for it that sshd was started with, wins over them, and `tidepool hosts show` says so. If the files still have lines of an old registration, it names those as well, also where the agent can't reload sshd. Take them out before you remove the setting or the option, or the gateway can't get in after the next reload. Where the agent can reload sshd, it sets its own lines within 5 minutes, or within an hour if it didn't see the change.

If you register a machine twice, with an agent and as an agentless host on the same sshd, the agent doesn't set the lines, or takes them out within 5 minutes, as they would refuse the users of the agentless one. It goes by the SSH host key you pasted or accepted for the agentless host.

On an agentless host, add the lines that `tidepool hosts add` and `tidepool hosts show` print to `sshd_config`, above any `Match` block, and reload sshd:

```text
AuthorizedPrincipalsCommand /bin/echo tidepool:host:<host id>:%u
AuthorizedPrincipalsCommandUser nobody
```

If the machine was registered before, remove the lines with its old id first, as sshd reads only the first ones. Until your lines are there the host refuses every login of the gateway's, and the refusal shows the lines. If you can't add them, `--certificate-names login` with `tidepool hosts add` or `tidepool hosts edit` has the certificates name the plain login too.

> **Warning:** With `login`, root on another of your hosts may get in to this one.

Hosts registered before Tidepool named the host in its certificates have `login`. Add the lines, check with `ssh`, and then run `tidepool hosts edit <host> --certificate-names host`. A certificate that names both works before and after you add the lines, so nobody is locked out meanwhile. Users of your own CA in the same file need the names the lines allow, too.

> **Warning:** Before you go back to a version of Tidepool without this, take the lines out of your agentless hosts, or they refuse every login. Agents that are connected take theirs out before they are replaced by the older version, and one that is rolled back after a failed upgrade does when it next connects. An agent that isn't running then can't. If you put an older binary on such a host yourself, delete both lines from `/etc/ssh/sshd_config.d/10-tidepool.conf`, or from Tidepool's block at the top of `/etc/ssh/sshd_config`, on the host's console and reload sshd, or the gateway can't log in there.

## Asking for access

A user can ask for a login for a limited time, and others approve it. What they may ask for is in their permission sets, under `request_access`:

```yaml
request_access:
  - labels: { env: prod }
    logins: [root, "@self"]
    sudo: true
```

On a host whose profile has `standing_access: false`, they can also ask for the logins that `host_logins` names. Anything else is refused at once. `sudo` is for `"@self"`, the user's own account, only.

On the web, "Request access" is on the Access page and beside each host that you can ask for something on. For labels it shows the hosts it covers before you send it. Send an approver the address of the request's page, since Tidepool tells nobody yet. Approvers decide there or under "To decide" on the Access page.

With the CLI, `tidepool hosts show <host>` says what you can use on a host and what you can ask for. This asks for `root` on every host labelled `env=prod` for two hours, and for your own account with sudo on one host:

```bash
tidepool access request --label env=prod --login root --duration 2h --reason INC-412
tidepool access request db-1 --sudo --duration 30m --reason INC-412
```

> **Note:** Tidepool doesn't tell approvers about a request yet, so tell one yourself. `tidepool access list` lists your requests and those you can decide on.

The host's profile says who approves, with `approvers`: `admins`, `label_approvers` or both. The second are users with an `approve_access` entry whose labels the host matches:

```yaml
approve_access:
  - labels: { env: prod }
```

`approvals_required` is how many different people must approve, 1 or 2, and `jit_max_duration` the longest time to ask for. Nobody approves their own request, not even an admin. With several hosts, each needs the approvals of its own profile. An approval is for the hosts the approver sees when they give it; if they may approve for more of the request's hosts later, they approve again to add them. One denial ends the request, and so does 24 hours without a decision. A user can have 10 requests waiting and make 30 in an hour.

An approver looks at a request and decides:

```bash
tidepool access show <request>
tidepool access approve <request>
tidepool access deny <request> --reason "use the runbook"
```

`access approve` shows the request first, then asks you to confirm it, and approves it for the hosts it showed that you may approve for and that the request still covers. Go by that text rather than by what someone told you about the request. In a script, `--yes` approves without asking. If the hosts change before the approval arrives, nothing is approved: you see the request again and are asked again, and with `--yes` the command fails.

`tidepool access cancel <request>` withdraws one of your own. The API token must be one they made themselves, with the scope `vm_control`, or `admin` to approve as an admin.

> **Note:** A token that an admin made for someone else can't request access or decide on it. That closes only the easy way for one admin to act as two people: an admin can still invite a second account for themselves and let it approve, or change the host's profile. Both are in the audit log.

The request covers the hosts that matched its labels when it was made. One that no longer matches drops out, and one that matches later needs a new request. The time runs from the last approval. `tidepool access grants` lists the grants that run, and `tidepool access revoke <grant>` ends one early and closes its connections. Its user can do that, an admin, and whoever may approve for all of its hosts that are still registered.

A grant stops giving a login when its user may no longer ask for it, for instance because the `request_access` entry is removed.

## Breaking glass

In an emergency a user can give themselves access without waiting for an approval, where the host's profile has `breakglass: true` and their permission sets have `break_glass: true`. Admins don't need the permission. It gives only a login they could [ask for](#asking-for-access), for a limited time and with a reason, and at most 10 times in an hour.

On the web, "Break glass" is on the Access page while a host that you can see allows it. It names the hosts and asks once more. With the CLI:

```bash
tidepool breakglass db-1 --login root --duration 1h --reason "INC-412: the disk is full"
tidepool breakglass --label env=prod --sudo --duration 30m --reason INC-412
```

The command shows every host the access is for, says on which of them you have it already, and asks you to confirm. What you can't have is refused before that question. A host that comes to match the labels, or takes the name, after you were shown the hosts isn't included. `--yes` skips the question. With labels it covers the hosts that match now and allow it. The API token must be one you made yourself, with the scope `vm_control`, or `admin` to do it as an admin.

> **Warning:** Tidepool messages nobody about it yet. Admins see it in their activity feed and as an open review, so tell one yourself.

Sessions that depend on it are recorded with output and input, whatever the profile says. That includes data you pipe to a command, such as `ssh root+db-1@tidepool.example.com 'psql app' < dump.sql`: all of it is in the recording, with any secrets in it. Bytes that aren't text show there as `\xNN`. The environment variables your SSH client sends are in it too, with their values; a session that sends more than 100 of them, or more than 32 KiB together with the name of its terminal (`TERM`), is refused. Copy large or secret files with `scp`, `sftp` or `rsync`, of which only the metadata is kept. If it gives your own account sudo, your open connections to that account close if they have sessions or forwards open, whatever the profile records, and you connect again. The same goes for the open connections to a login that you already have by an ordinary grant and break glass for. It ends like any other grant: by itself, or with `tidepool access revoke <grant>`.

The recording doesn't have everything a user can do in that time. It leaves out:

- direct logins, where the profile has `enforcement: direct_allowed`
- what goes through a port forward, such as a shell on another port
- what goes through a forwarded SSH agent
- the environment variables that come with a file transfer; the review says how many there were
- processes they left running before
- a program of their own that poses as `scp`, `sftp` or `rsync`, which passes for a file transfer; the review says which sessions were file transfers and how much they moved

> **Tip:** Keep `enforcement: gateway_only` in profiles with `breakglass: true`, so that everyone comes in through the gateway.

Once it is over, an admin reviews each use as justified or not, going by the reason and the sessions the user had on the hosts in that time:

```bash
tidepool access reviews
tidepool access show-review <grant>
tidepool access complete-review <grant> --outcome not_justified --notes "use the runbook"
```

On the web, the reviews are on the Access page under "Break-glass reviews", and the open ones on "Needs attention" too.

`access reviews` lists the open reviews, the oldest first, and with `--completed` the others. Completing one is for good and takes an `admin` token that the admin made themselves. Nobody reviews their own use, except an admin while they are the only one; the review then says so. Each review also names the other admins who were disabled, demoted or unlinked from their proxy identity in the 30 days before the grant and since, and who did it, and says how many of the sessions still run, which `access complete-review` shows before it asks. Both list what was recorded first, then file transfers, then forwards. They leave out forwards after the first 100 sessions, and say how many; `access show-review --all` shows them too. With `grant_expiry: continue`, sessions can go on after the review is completed. The user sees the outcome in `GET /api/breakglass`, but not the notes.

Reasons and commands are shown as they were typed. A character that can't be seen, or that changes the direction of text, shows as an escape such as `\u202e`, on the web and in what the commands print, and a typed `\u202e` as `\u005cu202e`. Letters that look like others aren't marked.

A request for a remote forward (`ssh -R`) has a row of its own, which says whether the host granted it, and on which port. The forward can go on until it is canceled or the connection ends. The row doesn't follow it, so the review doesn't count it among the sessions that still run. Each forwarded channel that the gateway relays has a session of its own.

> **Note:** A use that wasn't justified has no consequences by itself. Take `break_glass` out of the user's permission sets if they shouldn't do it again, which also ends their break-glass grants that run.

## Health

`tidepool hosts list` and `tidepool hosts show <host>` say whether a host can be reached:

- `ok`: its agent is connected, or the gateway reached its sshd.
- `unreachable`: its agent wasn't seen for 90 seconds, or the gateway couldn't reach its sshd twice in a row. `hosts show` says since when, and tells admins why.
- `key changed` or `key pending`: an SSH host key waits for an admin. See [Host keys](#host-keys).
- `unknown`: it wasn't checked yet, or checks are off.

The Hosts page shows the same, and filters by it. You can still try to connect to an unreachable host. The activity feed and the audit log record when a host becomes unreachable and when it can be reached again.

The gateway checks an agentless host every 5 minutes: it connects to the host's sshd, reads its host key and leaves without logging in. Set another interval in the configuration file, at least `3m`, or `off` to check none:

```yaml
hosts:
  check_interval: 10m
```

sshd logs each check as `Connection closed by <address> [preauth]`. With the default settings, neither sshd's `PerSourcePenalties` nor fail2ban locks the gateway out for that. fail2ban's `ddos` and `aggressive` modes count these lines, and an address and port gets at most four checks in ten minutes to stay below their default limit of five. Hosts registered at the same address and port share these. Those that reach one machine by different names or ports add up there. If you have set a lower limit, a longer `findtime` or higher `noauth` penalties, add the gateway's address to fail2ban's `ignoreip` and sshd's `PerSourcePenaltyExemptList`, or use a longer interval.

## Host keys

A host with an agent reports the keys its sshd uses, and Tidepool pins them. When the host gets new keys, the agent reports those and connections go on.

For an agentless host, give the key when you register it (`tidepool hosts add --host-key-file`, or "Register host" on the Hosts page), or later with `tidepool host-keys pin <host> --host-key-file <file>`. Without one, the first connection is refused, and the key it saw waits for an admin on the host's page, under "Needs attention" and in `tidepool host-keys list --registered-host <host>`. A key that doesn't match the pinned ones blocks the host the same way. Check the fingerprint on the host before you accept a key:

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Before an agentless host's key changes, pin the new one beside the old one with `tidepool host-keys pin`. Add `--replace` to drop the old keys.

### Two machines with the same key

When a host's agent reports a key that Tidepool knows for another machine, one of them is a copy of the other, or someone is passing one off as the other. A key that an admin accepted or pasted stays with its host. A host that an admin enrolled takes the key from one another user enrolled. Otherwise both hosts wait: nobody connects to either, and open connections close, until an admin decides.

The [checks](#health) of an agentless host read its key too, so this can happen without anybody logging in. The usual harmless cause is an address that now belongs to another of your hosts: the old host shows that one's key, and both wait if the key was pinned only because the agent reported it. Change the old host's address with `tidepool hosts edit`, or deregister it, then accept the key for the host that has it.

Machines made from one image often share host keys. Give the copy new ones:

```bash
rm /etc/ssh/ssh_host_*
ssh-keygen -A
```

Then restart its sshd. The old key still counts as the copy's, since its sshd could use it again, so accept the original's keys afterwards. To keep a key on both, accept it for each. Whoever is root on one of them can then reach the other with the logins Tidepool grants on the first.

Accepting covers all the keys the host's agent reported, and a host can report another machine's key beside its own. "Needs attention" and `tidepool host-keys accept` list them all, with the other machines that have each. Check every fingerprint on the host before you accept them:

```bash
tidepool host-keys list --registered-host db-1
tidepool host-keys accept --registered-host db-1 <key id>
```

In a script, name each fingerprint you checked with `--fingerprint`. When other machines have one of the keys, the command also needs the `--sharing` code it prints. `tidepool host-keys pin` needs it too, and `tidepool hosts add` takes it as `--sharing`. A key you paste is taken from the hosts whose agents reported it, which then wait.

Dismissing keys keeps them from being pinned when the agent reports them again, and other keys it reports with them wait for you.

> **Warning:** whoever is root on a host can have its agent report another host's key, which puts that host on hold until an admin decides. Root on a server can do the same to a host that a user other than an admin enrolled, and root on a host that an admin enrolled can get the key of a user's host pinned for theirs. Accept the keys of the hosts that matter to you, which protects them from this, and accept them again when they change. A key you pasted is protected already.

Tidepool can't compare a key it doesn't know. Another host can report the key of:

- an agentless host that has no key pinned and was never connected to, or whose key of that type you didn't paste. Paste all of an agentless host's keys when you register it.
- a host with an agent that hasn't reported its keys yet, as right after it enrolled.

After you upgrade to a version with host key checks, no host has reported its keys. Wait for the reports and accept them before you grant logins on the hosts. A host you confirmed for `gateway_only` before the upgrade is closed as soon as its agent has reported its keys, which nobody has seen: run `tidepool hosts confirm-gateway-only` for it again to check and accept them. `tidepool hosts show` says for which confirmed hosts no admin has done that.

### Deregistered hosts

"Deregister" on the host's page, or `tidepool hosts deregister <host>`, ends the host's connections and frees its name. Its agent then undoes what it set up there: it opens the host's own ways in again, takes Tidepool's settings and SSH CA out of sshd, and removes the accounts it made. The command waits up to a minute for that and lists what was removed and what was left. For a machine that is away, the agent does it when it is back; the host's page and `tidepool hosts show <host id>` show admins how far it is. The host must be able to reach the control server, with a clock that is at most 5 minutes off.

The homes of the accounts are kept, for root only. An admin can have them removed with `--remove-homes`. A home that has something mounted in it is kept. One that you moved, or that another account has, as after you renamed the account, is left as it is. So is one whose login or uid a directory such as LDAP has, and one whose account was gone from `/etc/passwd` before the clean-up, as when you moved it to a directory or deleted it yourself, since the home may be that of a user of the directory. In both cases, and when another account has the uid, the account's mailbox is left too. Otherwise it is removed when it is empty or with `--remove-homes`, and given to root if not. What was left is in the clean-up's report, and yours to remove. Tidepool looks only in `/etc/passwd` for other accounts whose home is in one that it removes, so don't use `--remove-homes` where a user of a directory has their home inside an account's home, or while a directory that has the same accounts is down. A home that was kept also keeps Tidepool from making an account with that name if you enroll the machine again, so move or delete it first.

Files that an account had outside its home keep its uid, which another account may get later. The list of what was removed has the uid; `find / -xdev -uid <uid>` finds them on one file system.

If you added Tidepool's SSH CA keys to a CA file of your own, sshd goes on trusting them. The command names that file; take the keys out of it.

Recordings of [direct sessions](#logging-in-past-the-gateway) that the control server didn't get before stay on the host, in `/var/lib/tidepool-agent/sessions`, and the command says how many. They may hold what was typed, so read or delete them. When you enroll the machine again, its agent deletes them.

The agent stays installed, does nothing and says so in its log. Remove its service, or give it a new join token to enroll the machine as a new host.

A host without an agent goes on trusting Tidepool's SSH CA. The command lists the lines to take out of its `sshd_config`; reload sshd afterwards. Do the same on a host that was deregistered with an older version of Tidepool, or whose agent is older: stop the agent, delete `/etc/ssh/sshd_config.d/10-tidepool.conf` or Tidepool's block in `sshd_config`, reload sshd, and remove the accounts listed in `/etc/tidepool/guests`.

If the machine is also registered as a host without an agent, nobody could log in there either once the agent has cleaned up. The command says so and asks first; without a terminal it needs `--force`. With `--force` it names the other host afterwards.

Until a host's sshd stops trusting the CA, another host that shows its key could reach it, so Tidepool goes on comparing keys with those of deregistered hosts. When the same machine is enrolled again as a new host, its keys wait until an admin accepts them, unless an admin enrolls it and another user had before. Keys that are pinned already stay pinned when another host with them is deregistered.

## Your own account on a host

On a host with an agent, a user can have an account of their own instead of, or beside, a shared one like `deploy`. The agent makes it when they first connect. Two settings allow it: the host's profile, with `login_mode: created` or `both`, and a permission set that names `"@self"`:

```yaml
host_logins:
  - labels: { env: prod }
    logins: ["@self", deploy]
    sudo: true
```

`sudo: true` gives the user's own account passwordless sudo, when the profile has `sudo: true` as well. It changes nothing for `deploy`. Admins have an account of their own on every host whose profile allows them, with sudo if the profile allows it.

`ssh db-1@<gateway>` connects to it when it is the only login there, and `ssh ivy+db-1@<gateway>` names it. It has the same name and ids as on the user's servers, and a home that stays on the host.

The agent makes an account only where the host has no account, group or home of that name and the ids are free. It also asks `getent`, so a directory such as LDAP counts, and refuses when that lookup fails. A directory client that is offline may answer that there is no such name, though, so keep Tidepool's names and ids apart from your directory's. When it refuses, the agent changes nothing, and the login stays with those who had it. Once an account is made for a user, nobody else can be granted its login, not even an admin.

A new account that already has rights Tidepool didn't give it is ended, and the connection is refused with the reason: a sudo rule for its name, as one in `/etc/sudoers.d/90-ansible` left by an earlier account, or a group that lists the name. Rules that apply to everyone on the host (those `nobody` has too) and the groups in `/etc/default/useradd` are your choice and are accepted, and so are the sudo rules those groups get, as long as nothing in the host's sudoers names the account itself. Where `/etc/nsswitch.conf` also reads sudo rules from a directory, such as `sss`, the agent can't tell whom a rule is for and refuses. It checks the same way for sudo defaults of the account's own, such as `Defaults:ivy !authenticate`, for each sudo on the host, as Ubuntu has `sudo.ws` beside sudo-rs, and, where `doas` is installed, for a rule that permits the account in `/etc/doas.conf` and `/etc/doas.d`. This is checked when the account is made, so what you give it later is yours to decide as well.

If you lock an account yourself, with `usermod --expiredate 1`, `usermod --lock` or a `nologin` shell, it stays locked: the agent opens only what it closed. That holds too after its user lost the account, and undoing your lock is enough to let them in again once they have it back. Don't use `passwd -l` for it on RHEL and its relatives, where it changes nothing on an account without a password. Accounts without a password don't age out, whatever `PASS_MAX_DAYS` says.

When a user loses their account, their connections end, and the agent locks it, takes its sudo away, and removes its processes and what it scheduled. The account and its files stay on the host, and open again when the user gets the account back. When they lose only sudo, their connections end and the account keeps working without it.

> **Warning:** Processes a user started as root with sudo keep running after they lose sudo or the account. The agent can't tell whose they are.

> **Warning:** Someone who had sudo can have left anything behind as root: sudo rules, SSH keys, services, cron jobs, setuid files. Taking their sudo away removes none of it. If you no longer trust them, rebuild the host.

> **Warning:** Deregistering a host removes these accounts only once its agent has [cleaned up](#deregistered-hosts). On a machine whose agent is gone they stay, with their sudo and their SSH keys, so remove them on the host yourself.

A host that is enrolled again tells Tidepool which accounts its agent made, and they stay with their users.

Sudo is one line an account in `/etc/sudoers.d/tidepool`. The agent checks every addition with `visudo`, and puts back what was there if the host's sudoers passed before and don't with it. It removes only its own lines, and adds none to the file once it holds anything else. The agent asks `sudo -l` what a new account may do, so a host with `Defaults !root_sudo` in its sudoers gets no new accounts until you remove that setting; `Defaults requiretty` is no problem. The host needs `sudo` installed and an `@includedir /etc/sudoers.d` in its sudoers, also in `/etc/sudoers-rs` if you made one, which sudo-rs reads instead. Without `sudo` the account works without it, and the user is told. When making an account or its sudo fails, admins see the agent's reason; other users are told to ask one.

## Making the gateway the only way in

A host's profile has `enforcement: gateway_only` by default. The agent then turns off passwords, authorized keys and every other way to log in to the host's sshd but certificates of Tidepool's CA.

> **Warning:** Everything that logs in with a key or password stops working on a closed host, also automation: backups, deploys, Ansible and git over SSH.

So an admin confirms it for each host first. Until then the host's own ways in keep working, and `tidepool hosts list` and `tidepool hosts show` say that it waits for confirmation:

```bash
tidepool hosts confirm-gateway-only web1
```

You can confirm it on the host's page too, which shows the same. The command shows that warning and the SSH host keys the host's agent reported, and asks. Compare the fingerprints with those on the host: confirming accepts these keys, so no other host's report can put the host on hold (see [Two machines with the same key](#two-machines-with-the-same-key)). In a script, pass `--yes` and `--fingerprint` for each key you checked. When the host gets new keys later, run the command again to accept those.

For automated setups, an admin can confirm in advance with `tidepool hosts enroll-token --confirm-gateway-only`. Nobody has seen the keys of such a host, so they are only pinned as its agent reports them, and another host that reports one can still put it on hold. While it is closed, nobody can log in to it then until an admin accepts its keys. Run `tidepool hosts confirm-gateway-only` for it once it has enrolled to prevent that. The confirmation lasts when the host's profile changes. A host that is enrolled again needs a new one; if it is closed then, it stays closed until an admin confirms it or gives it a profile with `direct_allowed`.

After that, a host is closed only once the gateway can get in: sshd listens on 127.0.0.1 or 0.0.0.0, port 22, and follows Tidepool's CA for every login, Tidepool has a pinned host key that sshd presents, and your `AllowUsers` and similar settings leave a login that the gateway may use from 127.0.0.1. A `ListenAddress` with `rdomain` doesn't count, since the agent can't tell whether the gateway's connections reach it. The order counts too: with `ListenAddress 0.0.0.0` and after it an IPv4 address of the machine other than 127.0.0.1, both on port 22 and neither with `rdomain`, sshd takes only the second, and the gateway can't get in. `ListenAddress 127.0.0.1:22` before every other `ListenAddress` avoids that. An sshd started with `-6` listens on no IPv4 address, so the gateway can't get in either. A profile with `standing_access: false` can close a host too: users then get in with a grant only, and an admin whom nobody can approve has to change the profile. `tidepool hosts show <host>` says under `Logins` whether it is closed, as its agent said last, and what is missing.

With `login_mode: created` the gateway uses only the accounts that Tidepool makes, so an `AllowUsers deploy` keeps it out and the host isn't closed. Add the users' logins to the list, or use `AllowGroups` with a group that new accounts get. In `AllowUsers` and `DenyUsers`, write addresses such as `*@127.0.0.1`; the agent doesn't look up host names. An `AllowUsers *@localhost` keeps the host from being closed even with `UseDNS yes`, where sshd would accept it, and so does a `DenyUsers` with a host name when `UseDNS` is on and it covers every login.

What it doesn't cover:

- Connections made before stay open. End them yourself if you need to.
- Logins with your own ways in aren't recorded while they are open.
- Only the sshd on port 22 is closed, not a second sshd, dropbear or another way in to the machine.
- Users with sudo can change the host's sshd. The agent notices at its next plan, at most 5 minutes later.
- With `login_mode: created` and no sudo in any permission set, nobody can administer the host through the gateway. Give someone `sudo`, or allow a login that can, before you close it.

Tidepool's settings are in `/etc/ssh/sshd_config.d/10-tidepool.conf`, or in a block at the top of `/etc/ssh/sshd_config` when that doesn't include the folder. Don't add your own there: the agent puts back what is changed, but the lines that close the host only while the gateway can get in. It doesn't change your other sshd settings. When one before Tidepool's, one in a `Match` block or an option sshd was started with leaves another way in open, nothing is enforced, and admins see which it is. Nor is anything when sshd was started with a `-o` option that has a line break in it, or when `sshd -T` prints 1 MiB of settings or more: the agent can't tell then what sshd's settings are. In a `Match` block, settings such as `ForceCommand`, `ChrootDirectory` and `X11Forwarding` are fine. Those that decide who logs in and how aren't, and neither is one the agent doesn't know: remove it from the block to have the host closed.

The agent doesn't have a closed host's sshd read settings that would keep the gateway out or open another way in, or that it can't judge. `tidepool hosts show` then says which setting it is. Fix it, and the agent reloads sshd within 5 minutes, or reload it yourself where the agent [can't do so safely](#enrolling-a-host). Don't reload or restart sshd before the setting is fixed: sshd would read it. The agent can't see that somebody did, so the message says that sshd may have read the setting already.

This also holds when Tidepool's file is deleted, or the `Include` for it. The agent notes in its state folder that the gateway is the only way in, within 5 minutes of closing the host, and while that note is there it doesn't take the host for an open one. It puts its lines back once `gateway_only` applies and the gateway can get in. Until then it doesn't reload sshd with settings that would open the host. A restart of sshd or of the machine would still open it.

Since OpenSSH 9.8, sshd turns an address away for a while after failed logins from it. The gateway's connections to a host with an agent come from 127.0.0.1 on the host itself, so failed logins there would lock everyone out of a closed host. The agent therefore sets `PerSourcePenaltyExemptList 127.0.0.1/32,::1/128` beside Tidepool's CA, on closed and open hosts. In exchange, anyone who can reach sshd from the host itself, also through a forwarded port, a proxy or a tunnel that ends there, can guess against it without being slowed down, also at passwords while the host is open. An account without a shell is enough if it may forward ports. If that matters on your host, turn passwords off with `PasswordAuthentication no` and `KbdInteractiveAuthentication no`, or set a list of your own as below.

If you have a `PerSourcePenaltyExemptList` of your own, the agent leaves it alone and sets none. When yours leaves out 127.0.0.1, or the agent can't set its own, `tidepool hosts show` has a `Warning` for admins with the line to add. Add it, and on a closed host fix what `gateway_only`'s error says, if it has one. Then check with `sshd -t` that sshd takes its settings, and that they still let you and the gateway in, and reload sshd. The warning goes away once sshd has read it. If you want 127.0.0.1 to stay out of the list, the warning stays too, and failed logins there can keep the gateway out for a while.

The same `Warning` says when sshd may not have read its settings as they are now, as after someone changed a file and didn't reload sshd. Logins through Tidepool may then fail although the host's CA trust is `ok`. The agent doesn't reload sshd for this, since the changed settings may keep you or the gateway out. Check them first with `sshd -t`, and that they still let you and the gateway in. Then reload sshd. The warning goes away within 5 minutes. If it stays, reload sshd once more, and if that doesn't help, restart it.

An sshd before 9.8 doesn't start with this setting. The agent takes it out within 5 minutes when it finds one installed, but doesn't start sshd. So keep another way in to the machine open, such as a console, when you install an older sshd, and start sshd again once the setting is gone.

> **Warning:** Keep console access to your hosts. If a host loses its pinned key or its trust in the CA after it was closed, passwords and keys stay off and the gateway can't get in either. The same happens when sshd reads a setting that keeps the gateway out, such as an `AllowUsers` line, and Tidepool doesn't undo that.

To get back in, fix the cause, or move the host to a profile with `enforcement: direct_allowed`: the agent takes its settings out again, for which it needs no SSH. sshd then reads its other settings as they are, which may turn passwords on. A line such as `AllowUsers` still keeps out whom it leaves out, and when `sshd -T` fails, only the console helps. Where the agent can't reload sshd safely, reload it by hand after the switch, once `sshd -t` takes its settings and they let you and the gateway in. If the agent doesn't run, delete the lines after `TrustedUserCAKeys` in `/etc/ssh/sshd_config.d/10-tidepool.conf` on the console, or in Tidepool's block at the top of `/etc/ssh/sshd_config`, check the settings in the same way, and reload sshd.

Opening a host by hand doesn't last. With `gateway_only` the agent closes it again when its checks say that the gateway can get in, and if the gateway then can't after all, you are locked out again. When sshd takes only keys, the agent can't see that you opened the host, and `tidepool hosts show` goes on saying that it is closed. So give the host a profile with `enforcement: direct_allowed`, before you open it by hand if you can.

Open a closed host the same way before you deregister it. Tidepool refuses to deregister it otherwise. For a machine that is gone, use `tidepool hosts deregister <host> --force`, or confirm it on the host's page; while its agent is connected, only an admin can. If the agent is still there, it opens the host, but if it can't, nobody can log in any more.

With `direct_allowed`, the host's own ways in stay as you set them. Tidepool doesn't record logins with the host's own keys and passwords. Users can also log in to the host directly with certificates from Tidepool, see [Logging in past the gateway](#logging-in-past-the-gateway).

The sshd of an agentless host is yours to set up: Tidepool can't enforce anything there, and says so.

### Logging in past the gateway

On a host whose profile has `enforcement: direct_allowed`, users can connect to the host's own address with a certificate from Tidepool, for the logins they have there. This helps where the gateway is far away, or while it is down. An admin sets the address under "Edit" on the host's page or in the CLI, with `--direct-port` for another port than 22:

```bash
tidepool hosts edit web1 --direct-address web1.example.com
```

Tidepool never connects to that address, and it doesn't use the name the host's agent reports. The host's page and `tidepool hosts show web1` say whether the host takes direct logins, and if not, why. It needs an agent, an accepted host key and certificates for that host only (see [Certificates for one host only](#certificates-for-one-host-only)). It also must not have a `ForceCommand` in sshd's settings, since that would run instead of the recorder.

Users write the entries for their SSH client with `tidepool ssh-config --write`, and include that file from `~/.ssh/config`. Then:

```bash
ssh web1.direct
ssh deploy@web1.direct
scp report.pdf deploy@web1.direct:
```

The entry's user is your own account when you have one there. ssh runs `tidepool ssh-cert` before it connects, which gets a certificate for a key you registered with Tidepool: the first one in `~/.ssh`, or the one you name with `tidepool ssh-config --identity`. The certificate is good for an hour at most, and the entry checks the host against the keys an admin accepted. While the control server can't be reached, or the host's agent isn't connected, the last certificate works until it expires. You can get 300 certificates at once and then one every 2 seconds, so a tool that logs in to more hosts than that at a time has to try some again. One login on a host has at most 64 direct sessions at once. Run `tidepool ssh-config --write` again when the hosts or your logins change. For a login that has no entry, as an admin's to any account, get the certificate with `tidepool ssh-cert <host> <login>` and pass the file it names to `ssh -o CertificateFile=`.

Direct logins don't forward ports, and mosh isn't available. Connect through the gateway for those. Agent forwarding works if your permissions allow it. A login that you have by breaking glass works only through the gateway, and so does root where sshd's `PermitRootLogin` is `forced-commands-only`.

When you lose the access to a login, your direct sessions with it end and the certificate is refused, also when you get the access back. `tidepool ssh-cert`, and so ssh with these entries, gets a new one once the last is a minute old. The same happens when you lose sudo on your own account or the permission to forward your agent. While the host's agent isn't connected, this waits: a certificate from before works until it expires, and open sessions go on.

What was recorded until then goes up to the last moment, as far as the profile records it. When the host's agent can't be sure of that, the recording is marked incomplete.

> **Warning:** Direct sessions are recorded on the host itself, and whoever logs in with a shell can avoid that. A program they start can go on outside the recorder, the account's own startup files run in the session, and root can change the agent and the recordings on the host. On a login that several people share, one of them can have a session recorded as another's. If you need complete recordings, as with `recording: output_input` or `standing_access: false`, use `enforcement: gateway_only`.

A profile's session limits don't apply to direct sessions, and when its `recording` changes, those that are open are recorded as before.

### An sshd for the gateway alone

sshd takes only so many connections at once that haven't logged in (`MaxStartups`, by default it drops some from 10 on and all from 100 on). The gateway's connections to a host with an agent count among them, so anyone with a shell on the host can keep everyone out by holding that many open. If that matters on your hosts, turn on "sshd for the gateway alone" in their profile, in the web UI under Admin, Host profiles. In a file for `tidepool host-profiles publish` it is `gateway_sshd: true`; the file must have every field the profile sets, since publishing replaces them all. In `host_defaults` it is on for all profiles that don't set it.

The agent then has a new sshd started for each login through the gateway, with the options of the one that listens on port 22. Before you turn it on, know that:

- On a host with systemd, the agent adds the units `tidepool-sshd.socket` and `tidepool-sshd@.service` in `/run/systemd/system`. They listen on no address that the rest of the machine can reach.
- Changes to sshd's settings apply to logins through the gateway at once, before you reload sshd. With settings that sshd refuses, the gateway goes to the sshd that runs, which still has the old ones.
- What you set on `ssh.service` itself, such as `LimitNPROC` or `ReadOnlyPaths` in a drop-in, doesn't apply to logins through the gateway. Put it in a drop-in in `/etc/systemd/system/tidepool-sshd@.service.d/` too, or set limits in `/etc/security/limits.conf`, which apply to both when sshd uses PAM. The agent's log names your files for `ssh.service`.
- With systemd, the log of these logins is under a unit for each connection, `tidepool-sshd@...service`. `journalctl -u ssh` and tools that filter on `ssh.service` don't show them; `journalctl -u 'tidepool-sshd@*'` does.
- Each time the agent reads its plan, about every 5 minutes, it tries the setting with a connection, which leaves a line in sshd's log.
- When the agent can't tell which options sshd was started with, the gateway uses the sshd that runs, and admins see a warning. This is so with a line break in an option, with very long options, with an sshd that was started under another name, and with a command that is followed by an option of its own or a flag of sshd's, as in `-o "ForceCommand=internal-sftp -R"`. To have an sshd for the gateway alone again, put the command in sshd's settings files instead, or sshd's own flags before it, and restart sshd.
- Whenever the gateway has to use the sshd that runs, it gets in only when that one listens on `127.0.0.1:22`. If yours has port 22 only on other addresses, add `ListenAddress 127.0.0.1`.
- The gateway still gets in while `ssh.service` is stopped, unless the agent couldn't tell its options. To keep it out, stop the agent.

It has no effect with systemd before 242, or on a host without systemd where SELinux is enforcing, sshd was started with `-f`, or sshd's settings have a `Match LocalPort`. `tidepool hosts show` then has a `Warning` for admins with the reason, and the limit stays. An agent of an older version ignores the setting, without a warning.

To take it back, set it to `false`. The agent acts on that when it next reads its plan, up to 5 minutes later: it stops and removes the socket unit, and open sessions go on. Deregistering the host removes the socket too. Before you remove the agent by hand, turn it off and wait 5 minutes, or the socket stays. If it did, run `systemctl stop tidepool-sshd.socket` there. What is left goes away when the machine restarts.

## Labels

Permission sets match registered hosts by their labels. A label comes from one of four places, its source, which `tidepool hosts list` and `tidepool hosts show` print after it:

- `enrollment` - the host's registration or its join token.
- `ui` - an edit on the host's page, with `tidepool hosts labels` or the API.
- `agent` - the host's agent, which reports `os`, `arch` and `hostname`.
- `discovery` - the tags of a cloud instance.

> **Warning:** `os`, `arch` and `hostname` come from the machine itself. A compromised or malicious host can report anything, so don't grant access on these three alone. Name a label that you set as well:

```yaml
host_logins:
  - labels: { env: staging, os: linux }
    logins: [deploy]
```
