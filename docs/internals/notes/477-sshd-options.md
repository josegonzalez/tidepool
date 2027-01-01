# #477 decode the options for the gateway's own sshd

## What the PRD said

§7.11.3 had the gateway's own sshd run with the options of the sshd that listens on port 22. It didn't say how the agent reads them, or what happens when it can't.

## What was done

The gateway's sshd gets the options as the listener was given them. When the agent can't tell them, it starts none, and the gateway goes to the listener as it does when the new sshd doesn't work. That also holds while sshd is stopped, until the agent sees an sshd whose options it can tell. The agent can't tell them with a line break in an option, a command line that is cut or takes 4 KiB or more, an sshd that was started under another name, and an option whose value is a command when a word with a dash other than `-o` follows it. `sshd_warning` says that the gateway gets in then only where sshd listens on `127.0.0.1:22`. PRD §7.11.3 and §7.35.4 say so.

In the unit, every byte outside printable ASCII is written as `\xNN`.

Four limits stay. In a title, `-o "ForceCommand=x -o Y=z"` reads as two options; when `Y` isn't a setting of sshd's, the new sshd doesn't start and the listener is used. A word with a dash in a value that isn't a command is taken for a flag. An agent that starts while sshd is stopped uses the unit that an agent before it left, with the options that one has. And a cut title can mislead when an option holds ` [listener]` right at the cut.

## Why

With `-o "DenyUsers=a<tab>root"` the host's sshd refused root, and the gateway's let root in, since it got `a\troot` as one name. `ForceCommand=internal-sftp -R` lost its `-R`, two spaces became one, and options past the first 4 KiB were gone. This was tried with 8.2, 8.9 and 10.0. 7.6 has no title, so its options were right but for the 4 KiB.

The user chose that a command with options of its own has the gateway use the host's sshd, with a warning, rather than drop them. sshd's title doesn't say where a value ends, so a command that one of sshd's own flags follows, such as `-e`, counts as such a command too.

systemd ends a line of a unit at a carriage return and ignores a line that isn't UTF-8. Without `\xNN`, an option with a carriage return and `User=nobody` added that line to the unit. All bytes arrived as they were given with systemd 249 and 257.
