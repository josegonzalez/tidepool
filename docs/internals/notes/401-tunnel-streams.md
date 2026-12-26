# #401 Sharing out a tunnel's streams

## What the PRD said

§7.6.2 gave a tunnel 64 streams, and said nothing about who may take them. Only a forward into a devcontainer left 8 free.

## What was done

Connections through the gateway leave the last 8 free too. A user with 4 connections or more to a server or host gets another only while more than 16 of the other 56 are free. Forwards into a devcontainer and previews stop at 40 as well, as they could otherwise fill what is kept for users with few connections, and anyone with a link can open a public preview. Public previews stop at 32, so anonymous visitors can't keep the owner out of the private ones. The gateway's refusals say that there are too many connections, and a preview says so too.

A server without a devcontainer forwards through sshd. Whether it has one takes a stream to ask, so while 40 are in use the agent's last answer counts for a minute, and a forward is refused after that, or when there is none yet. A devcontainer that started within the minute isn't known: the forward still goes to the server's own port.

A preview that finds no stream waits for one, within the 2 seconds a request may wait for its place, so a page that loads many things at once gets them all. A server with more than 2 requests at once keeps their connections for a second, as closing each and dialing again took more streams than the requests did. Requests wait for a place in the order they came.

Every connection counts for its user for as long as its stream is in the tunnel: SSH, web terminal and mosh, a ProxyJump's connection to its target, and one that goes on after its grant ended (`continue`). An agentless host has no tunnel, so none of this applies to it. The other limits of a user (20 connections, their sessions) come first and are unchanged.

PRD sections updated: §7.6.2, §7.11.1, §7.18.3, §7.20.3.

## Why

Three users with 20 connections each and one with 4 took all 64, so nobody else got in, not even the owner, and the control server couldn't ask the agent to end an account.

It is no protection against many accounts that work together: 2 users with 20 connections and 4 more with 4 each still fill the 56. The control server gets through then too.

Asking the agent for a guest's account counts as one of the guest's connections, until the agent is done with it, also when they hang up before: a guest who connects and hangs up again and again would otherwise take the streams that are kept free. A registered host shows its key before the account is asked for, so the connection is open by then: it takes a second stream when it opens and keeps it for that request, which so never fails for want of one. Both count for the user until the account is made. Only the control server's own requests, as ending an account or taking its sudo away, may take the last 8.
