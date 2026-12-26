# #271 play a recording in the terminal

## What the PRD said

§7.23 listed `recordings play` with nothing about it.

## What was done

`tidepool recordings play` downloads the recording, plays its output with its timing and puts the terminal back at the end or when it is stopped. `internal/recording/play` reads the output as a terminal does and writes again only the sequences on a short list, each made from its checked parts. To a file or another program it writes plain text at once. §7.23 describes it.

The example of `recordings download` that piped a recording into `asciinema play` is gone, since that passes the recorded output on to the terminal as it is. `recordings download` refuses to write to a terminal for the same reason, and the session page names `recordings play` when JavaScript is off.

## Why

What a recording holds was written by another user's programs, and the person playing it is often an admin. A list of what is harmful would miss what one terminal or another adds, so the list is of what is harmless. Some programs' screens can look a little different for it, such as those that set the terminal's palette.

A terminal that doesn't read UTF-8 can take a control sequence from the bytes of ordinary letters (`U+071B` ends in the one byte form of `ESC [`), so it gets only ASCII. A recording can also draw a prompt and pause, and what is typed at it would run in the viewer's shell afterwards, so the terminal doesn't show typed keys and drops them. They are dropped as they come, since Linux keeps back what a terminal has no room for, as from a large paste, and would give it to the shell (#388). What is typed at the very moment the player ends can still reach the shell.

The recording is kept in a file without a name while it plays, so that a long one doesn't hold a connection to the control server open for hours.
