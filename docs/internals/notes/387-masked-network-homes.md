# #387 Mask secrets in network home messages

## What the PRD said

§7.20.1 said the owner's secrets are masked in the steps' details, whichever step's command printed them, and that such output is left out while a secret file can't be read. It didn't name the messages a network home's scripts give outside a bootstrap run, which left the agent unmasked. §7.9.6.1 said home credentials are never in logs, but what a script printed of them was.

## What was done

The home message after a reboot and the result of an unmount go through the same masking as a bootstrap step. When a secret file can't be read, what the script printed is left out of them and goes to a file of its own in the agent's state folder, and the agent's own words stay.

A secret file in a network home is out of reach once the home is unmounted. The agent now reads those it hasn't read yet before it runs the unmount script, and before it unmounts what a failed mount script left, in a bootstrap too, for at most 5 seconds in all. When a mount script failed and the home isn't mounted after it, the output is left out while there are secret files the agent hasn't looked at in the mounted home since it started, as the script may have mounted the home itself for a while. So after a restart of the agent the output of a mount that fails is only on the server, for an owner with secret files.

The owner's home credentials are masked too, in what the template's scripts say: the `setup_script` and `network_mount` steps, the home message, the unmount's result and what is left out of them. A credential is often a settings file or a keytab, so its lines, their values, a URL's password and the base64 form are masked by themselves. One that was changed or removed stays masked until the agent restarts, as the mounted home may still use it.

What a failed `usermod` prints counts as printed output, no longer as part of the error. It is left out while a secret file can't be read, and it isn't in the server's error or the agent's log any more. When the agent sets the login shell for direct access, which has no progress log, it goes to a file too.

The files with what was left out are removed after a day.

§7.9.6.1 and §7.20.1 are updated.

## Why

The scripts run as root and may print what the home holds. A file that is gone holds nothing back, so without reading it first a secret of an unmounted home would have been sent as it is.

The home credentials are not masked in what the owner's own commands print, nor in the other steps and a refresh of the secrets, which can name the owner's files, repository and secrets. Those commands run as the owner, who can't read the credentials without being root, so they can't leak one. Masking would make the progress log an oracle: `***` in the place of a printed guess says that the guess is right, and as the agent masked any end of a secret at the start of an output that was cut, a guess could be made a character at a time. That is closed for every secret now: the first 7 bytes after a cut are always masked, right guess or wrong. The owner's own secrets give nothing away like this, as the owner can read them.

Two limits stay. A template's script that prints what the owner controls, such as file names, can confirm a guess of a whole credential, one or more with each mount or unmount. And someone who can read a server's progress log and controls what the owner's commands print, such as whoever runs the Git server a clone talks to, can test guesses of the owner's own whole secrets, each time the owner runs the command.

The user decided that the output of a failed mount stays left out for owners with secret files, though it often says why the mount failed.
