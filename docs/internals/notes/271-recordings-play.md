# #271 play a recording in the terminal

## What the PRD said

§7.23 listed `recordings play` with nothing about it.

## What was done

`tidepool recordings play` downloads the recording, plays its output with its timing and puts the terminal back at the end or when it is stopped. `internal/recording/play` reads the output as a terminal does and writes again only the sequences on a short list, each made from its checked parts. To a file or another program it writes plain text at once. §7.23 describes it.

The example of `recordings download` that piped a recording into `asciinema play` is gone, since that passes the recorded output on to the terminal as it is.

## Why

What a recording holds was written by another user's programs, and the person playing it is often an admin. A list of what is harmful would miss what one terminal or another adds, so the list is of what is harmless. Some programs' screens can look a little different for it, such as those that set the terminal's palette.

The recording is kept in a file without a name while it plays, so that a long one doesn't hold a connection to the control server open for hours.
