# #466 another host's names when sshd can't be reloaded

## What the PRD said

§7.35.3 had the agent replace lines that name another host with this host's, where it can reload sshd safely. Without that they stayed, and nothing told the admin that they kept the gateway out.

## What was done

The lines still stay there. The names' error, and `gateway_only`'s on a closed host, say which lines to take out of which files, that the user line stays if another command needs it, and that a host whose `certificate_names` is `host` needs its own lines instead. The names' error also says what to check, and that a reload helps only after that. `hosts show` has it for such a host too. The line for direct logins isn't named, since the agent takes it out itself at each plan while sshd doesn't use this host's name.

The agent no longer writes its lines and undoes them at every plan while another setting wins. `sshd -T` says what sshd uses. Where only a try can tell, a failed one counts for an hour, or until the files or options that the agent sees change, or it starts again. The hour is for changes that it doesn't see, since sshd reads some `Include` lines otherwise than the agent. For an option that sshd was started with, it doesn't try. An error on a host where a `none` hides another host's lines says to take those out before the `none` is removed.

Messages that ask for a reload by hand say to check first that sshd takes the settings and that they let the admin and the gateway in.

## Why

The issue asked for this host's lines in place of the others. An admin has to reload sshd by hand either way, and the agent can't undo a change that sshd refuses there. Taking the lines out was tried too. It needed its own handling for edits that were cut short, for commands of the admin's that rely on the user line, and for hosts whose certificates name them alone.
