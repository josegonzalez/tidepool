# #275 Listen addresses on port 0

**What the PRD said** - Nothing about the listen addresses' port range; the configuration took ports from 1 to 65535 and rejected two listeners on the same port, port 0 included.

**What was done** - The four listen addresses take port 0, which binds any free port and is logged with the listener's address. Listeners on port 0 never count as sharing a port, and `server.agent_url` must be set when `server.agent_listen` uses port 0. §7.25 and its configuration reference say so.

**Why** - The integration test's free-port helper once handed out the same port twice, so the server refused to start. With port 0 the test lets the kernel pick each listener's port and reads the addresses back from the log, so they can't collide. The lead approved the product change.
