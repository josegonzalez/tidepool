# Registered hosts

## Enrolling a host

`tidepool hosts enroll-token --profile <profile>` prints a join token, the CA certificate and the command to run. Save the certificate on the host and run the command there as root:

```bash
tidepool agent enroll --agent-url https://tidepool.example.com:8443 --ca-file tidepool-ca.pem
```

It asks for the token, enrolls the host and then runs as its agent. Run the same command from a service unit afterwards: an enrolled host needs no token. To enroll without a terminal, put the token in a file that only root can read and pass `--token-file`.

If the host lost its state directory, enroll it again with a token from `tidepool hosts enroll-token --host <host>`, which keeps its name, profile and labels.

The agent refuses to run from a state directory copied from another machine, which it tells by `/etc/machine-id`. A clone that keeps the same machine id isn't detected.

The agent sets `TrustedUserCAKeys` in the host's sshd, and nothing else. sshd takes a single file of CA keys, so on a host that already has one the agent changes nothing, and logs and reports which file it found. `tidepool hosts show <host>` says whether the host's sshd follows Tidepool's CA, and tells admins what keeps it from doing so. To let Tidepool in, add the keys in `/etc/ssh/tidepool_user_ca.pub` to that file. The agent doesn't follow a rotation of Tidepool's CA in a file of yours, so update the keys there when you rotate it.

After it sets `TrustedUserCAKeys`, the agent has the running sshd reload. If it can't be sure which process that is, it reloads nothing, and `tidepool hosts show` says that it didn't see an sshd it could be sure of. The setting stays in place, and the agent looks again every 5 minutes. Reloading sshd by hand doesn't clear the message, because the agent can't see that you did. It clears once sshd runs in a way the agent recognizes, which is one of these:

- as the systemd unit `ssh.service` or `sshd.service`, or through `ssh.socket` or `sshd.socket`;
- on its own, with the settings in `/etc/ssh/sshd_config`, on a port they name. With a port given by `-p` instead, its pid must be in `/run/sshd.pid` or `/var/run/sshd.pid`, so don't set `PidFile none`. It must be the only sshd on its port, and started with a normal environment, such as one with a `PATH`: with an almost empty one its process title is cut short, and the agent can't read its options from it.

A systemd unit of another name works only without a mount namespace of its own, which settings such as `PrivateTmp=yes` make, and without a socket unit. The agent doesn't recognize an sshd that runs with `-f` and another file.

When only a `Match` block names a file of yours, the block's setting wins for the logins it matches, so Tidepool's certificates wouldn't work for them. The agent changes nothing then either. Add Tidepool's keys to your file, and set Tidepool's file for all other logins yourself, above the first `Match` block of `/etc/ssh/sshd_config`:

```text
TrustedUserCAKeys /etc/ssh/tidepool_user_ca.pub

Match User deploy
  TrustedUserCAKeys /etc/ssh/corp_ca.pub
```

Then reload sshd. The agent keeps `/etc/ssh/tidepool_user_ca.pub` up to date, and `tidepool hosts show` says that sshd follows Tidepool's CA, except for the logins of the block. A retired key keeps counting for those until you take it out of your file. If they don't need your own CA, remove the block's setting instead and the agent does the rest.

## Labels

Permission sets match registered hosts by their labels. A label comes from one of four places, its source, which `tidepool hosts list` and `tidepool hosts show` print after it:

- `enrollment` - the host's registration or its join token.
- `ui` - an edit with `tidepool hosts labels` or the API.
- `agent` - the host's agent, which reports `os`, `arch` and `hostname`.
- `discovery` - the tags of a cloud instance.

> **Warning:** `os`, `arch` and `hostname` come from the machine itself. A compromised or malicious host can report anything, so don't grant access on these three alone. Name a label that you set as well:

```yaml
host_logins:
  - labels: { env: staging, os: linux }
    logins: [deploy]
```
