# #357 The end of an empty input in a devcontainer

## What the PRD said

§7.20.3 said that a session in a devcontainer runs with `docker exec`. It didn't say what happens when Docker loses the end of the session's input.

## What was done

A session without a terminal has one line of Tidepool's, a newline, in front of its input. The script that starts the session in the container reads it away before it runs the shell, the command or `sftp-server`. The line isn't the user's, so it isn't in the recording and doesn't count toward the session's bytes.

For a session through the gateway the login shell copies the input to docker, where docker had the session's own descriptor before. Nothing waits for the copying: a command that ends ends the session, also while the user's side stays open. The recorder of a direct session copied the input already. Sessions with a terminal are as they were, since a terminal's input doesn't end.

PRD sections updated: §7.20.3.

## Why

`docker exec -i` with an empty input now and then never returns: Docker loses the end of the input when it comes before the command runs, and the command waits for it. On GitHub's runners that was 40 of 18,000 runs with Docker 29.4.2 and 13 of 9,000 with 29.10.2. With the line in front of an empty input it was none of 6,000 with 29.4.2, where 4 of 1,500 hung without it in the same job.

Through the gateway the end of an empty input was lost before it reached the server as well, which is #371 and fixed there.

Holding the end back for a moment works too, but the time it takes depends on how busy the machine is.

A shell's `read` takes one byte at a time from a pipe, since what follows the line belongs to the programs it starts. This was checked with the shells images have as `/bin/sh`: dash (Debian), busybox (Alpine) and bash (Fedora), with binary data, `scp` with both of its protocols, `rsync` and git.

No issue of Docker's for this was found. [containerd#4489](https://github.com/containerd/containerd/issues/4489), still open, has the same symptom with containerd's own `ctr`, and a comment there says that containerd ignores a request to close the input that comes too early. Whether that is what happens here wasn't confirmed. Once Docker passes on an early end, a few thousand runs of `docker exec -i <container> cat < /dev/null` end without one that hangs, and the line can go.
