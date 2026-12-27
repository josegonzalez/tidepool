# #457 ask the running sshd before reporting a host as trusted

## What the PRD said

§7.35.1 had a registered host's agent report `ca_trust` as `ok` once `sshd -T` named its CA file and its own last reload wasn't in doubt. `sshd -T` answers from the files. When somebody changed them later, the running sshd could refuse the gateway while the host was reported as trusted.

## What was done

The agent looks at the start and the end of each plan whether the sshds on port 22 have read their settings as they are now, and keeps what it found in `sshd-seen` in its state directory. When one hadn't at the start and still hasn't at the end, `ca_trust` stays `ok` and `sshd_warning` asks an admin to check the settings and reload sshd. The agent doesn't reload sshd for it and turns nothing off. While `ca_trust` is `failed`, it only logs the warning. Where the warning about sshd's penalties asks for a reload too, this one comes first and that one leaves its request out, since this one says what to check before.

A user of the host can have the kernel leave sshd's sockets out of a read of `/proc/net/tcp`, by closing others at the right time. So an sshd that the agent knows goes on as long as its process has the same start time and stack and still holds one of its sockets, whether it is listed or not, and the agent lists new ones twice. PRD §7.35.1 and §7.35.4 say so.

What it doesn't notice: a problem from before the update that brought this, an edit in a plan after sshd started over in it, an sshd that read an edit which the agent was trying and then undid, when systemd holds the sockets and a reload just before hadn't finished, a change of the vendor's `sshd_config` on a host without `/etc/ssh/sshd_config`, whose change time isn't among those the agent compares, and an sshd that started over since the last plan and is missing from both lists at the start of the next one.

What it may warn about though nothing is wrong, until sshd is reloaded once more: a settings file or its folder that was touched, without another content, after sshd started over since the last plan; and, without a usual pid file, an edit with a reload before the next plan. While `sshd-seen` can't be written, the warning can stay after a reload. It also stays until a restart when systemd holds the sockets, sshd writes no usual pid file and the kernel starts every stack at the same address.

## Why

The user decided that it only warns. The title asks for a check before a host is reported as trusted, and a reload would often repair it. But an admin's edit may keep the gateway out, and having sshd read it would then lock out everyone who comes through Tidepool. It isn't `failed` either, since that would turn direct logins off on a host that may work.
