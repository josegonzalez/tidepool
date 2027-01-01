-- What became of a user's request for a remote forward (ssh -R), which has a
-- row of its own under break-glass (PRD §7.35.7). forward_answer is granted,
-- refused, no_answer, not_wanted or unrecorded, and NULL for any other session.
-- forward_port is the port that the host granted, NULL for a socket and when
-- it isn't known. Nobody kept the answers to requests from before this. One
-- for a socket without a path has the request's type alone as its command.
ALTER TABLE sessions ADD COLUMN forward_answer TEXT;
ALTER TABLE sessions ADD COLUMN forward_port INTEGER;
UPDATE sessions SET forward_answer = 'unrecorded' WHERE kind = 'forward' AND (command LIKE 'tcpip-forward %'
  OR command LIKE 'streamlocal-forward@openssh.com %' OR command = 'streamlocal-forward@openssh.com');
