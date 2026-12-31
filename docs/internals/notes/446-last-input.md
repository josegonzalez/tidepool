# #446 The last input of an ended direct session

## What the PRD said

§7.12 said that the recorder sends everything to the agent before it passes it on, and that the agent ends the sessions of an account whose access was taken away. It didn't say what becomes of what the agent hasn't read by then.

## What was done

The agent goes on recording after it told the recorder of the end, until the recorder closes its connection, which it does as soon as it reads the message. That takes a second at most, and ends sooner once 1 MiB came that isn't saved, which is more than a recorder of Tidepool's ever sends. A file transfer has only the second. The agent doesn't save the session or answer the recorder meanwhile. Taking the access away at sshd doesn't wait for any of it.

An exit status, or the recorder's own end, that comes after the end changes nothing. Neither does a recording that is full by then: the session keeps the reason `access_revoked`, and its recording is incomplete. Without that, a user could turn the reason into a failed recording. A write that really fails still ends as `recording_failed`, which the audit log has as a failure.

The end marker says that the last of what was typed and printed may be missing when the agent can't rule it out, and the recording is then marked incomplete, which the session's page shows. That is when the agent reached one of the two limits, stopped itself in that second, closed the connection of a recorder that didn't take what the agent wrote for 5 seconds, or refused to resume a session whose lease had just ended. The marker isn't on the player's timeline.

The PRD's §7.12 and the schema's comment on `recordings.incomplete` were updated.

One gap stays, in the recorder. When the agent closes the connection first, a recorder that can resume its session takes that for an agent that restarts, and can pass on a little more before it reads the end. That is left where the recording failed or the agent closed the connection itself, and those recordings are marked incomplete. It gets an issue of its own.

## Why

The recorder passes input and output on once they are in the agent's socket, and the agent dropped what it hadn't read when it ended the session. In 100 sessions each, 12 to 28 with input and 9 to 58 with output lost some, up to 224 KiB.

The agent waits for the connection to close, not for a new message, so sessions whose recorder is from before the change are complete too.

Recording what comes after the end gives a user nothing: the recorder passes on what they type only until it reads the message, as before, and a user who controls the recorder could always keep a program running outside it.
