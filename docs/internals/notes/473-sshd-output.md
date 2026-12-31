# #473 read only standard output of sshd -T

## What the PRD said

§7.35.4 had the agent check sshd's settings as `sshd -T` shows them with the options the running sshd was started with. It didn't say which options, or what counts as a setting in what sshd prints.

## What was done

Only standard output counts. Standard error is still in the error when `sshd -T` fails, after standard output. The agent reads less than 1 MiB of settings, where it kept the last 64 KiB before, and with more it can't tell them. `-4` and `-6` go to `sshd -T` as well, and an option from sshd's title goes there as sshd was given it. An sshd with a line break in a `-o` option is one whose options the agent can't tell. PRD §7.35.4 says so.

A closed host with nothing unfinished stays closed when the agent can't tell, with the error, and opening or deregistering a host is never held up by it. When a closing isn't finished and sshd has read the settings, the host opens, as for other settings that the check refuses. With a line break in an option the agent also doesn't set the host's own certificate names, and lets no direct logins in. Two sshds on port 22 of which one has `-4` and the other `-6` have different options now, so the agent can't tell them either.

Two limits stay. sshd's title doesn't keep the words of a value together, so a word that starts with a dash counts as an option: with `-o "Banner=/etc/b -4"` the agent takes `-4` for a flag. And the sshd that the agent starts for the gateway's own connections (`gateway_sshd`) still gets options from the title as they are there, with `\t` for a tab.

## Why

A warning holds the name of an included file, which may have line breaks in it. Settings from sshd's files can't hold one, but a `-o` option can, and sshd prints it as it is. When output is cut to its end, the end of a long value can be left as a line of its own, and the settings before it are gone.

OpenSSH 7.6 shows its options as they were given. Since 8.2 its title has a line break as `\n`, a tab as `\t`, and so `\r`, `\b`, `\a`, `\v` and `\f`, a backslash as two, and other bytes that aren't printable ASCII as three octal digits, so the agent would otherwise ask about another value. An sshd with `-4` takes an address such as `[::ffff:127.0.0.2]:22` for an IPv4 one, and one with `-6` listens on no IPv4 address. This was tried with 7.6, 8.9 and 10.0, and the title's characters with 8.9 and 10.0.
