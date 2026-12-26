# #311 sshd's port can be taken during a reload

## What the PRD said

§7.35.1 said that the agent reloads the sshd it finds, through systemd or with a SIGHUP. It said nothing of the moment in which sshd has closed its port and not yet bound it again. A local user who kept trying to bind the port in that moment got it, and sshd ended.

## What was done

The agent has sshd reload only when it has to, only when users are kept off sshd's port, and then checks that sshd has every address back, as §7.35.1 now lists. The kernel's limit `net.ipv4.ip_unprivileged_port_start` is what protects the port. On a registered host the agent leaves an sshd above the limit alone and asks an admin to reload it. On Tidepool's own servers it raises the limit for the reload, or, where `/proc/sys` can't be written, waits until no user's processes run.

The server's first `sshd` step reloads sshd even while such a process runs: Tidepool has let nobody in yet, and an image that starts sshd and a service of its own keeps working. The step fails when an address was taken. A note in the state directory (`sshd-first-step`) says that this step is under way. It counts only while no account has principals, and is made only on a machine without anything of an earlier step, so a note that is missing or was copied with an image never leads to a reload while other people's processes run.

`sshd-told` now holds which sshd has read the settings, with the change times of the settings files, and which addresses one lost. `sshd-port-limit` holds the limit to put back.

The two Docker examples set the limit to 23. The OpenTofu module ignores a change of that setting, since it would replace the containers of existing servers.

## Why

The lead chose to reload at the first step and check after it, and to let the step succeed when the agent isn't sure which sshd to tell, with a warning that password logins may still work. Failing there would end servers whose image has the settings already.

Nothing keeps the port itself during a reload: sshd can't take over a socket, and the kernel lets any user bind a port beside another socket that doesn't listen on it. Getting the port back afterwards would mean ending users' processes, and in a container the agent often can't tell which one has the port.

The agent doesn't raise the limit on a registered host, since the host is its operator's and the agent changes only sshd's settings there. A program with `CAP_NET_BIND_SERVICE` can still bind sshd's port during a reload.
