# #336 Give an agent its plan when a terminate is given up

## What the PRD said

An agent of a server that is terminating gets `404 unknown_server` for its plan (§13.12), and a terminate whose final push keeps failing puts the server back to the state it had (§7.9.5). Nothing was said about when an agent that reconnected in between asks for its plan again.

## What was done

An agent that is told there is no plan as its tunnel opens asks again, waiting from a second up to a minute between tries, until it gets one or the tunnel ends, and asks at once when the control server tells it that its plan changed, as it does when it puts a server back to `bootstrapping`. §7.4.1 is updated.

## Why

The agent stopped asking until its tunnel opened again. A server put back to `bootstrapping` could wait for a run nobody started until its deadline marked it failed, and one put back to `running` went without what the plan carries, such as its sync home's periodic push.

A stop can't leave the agent like this. A `stopping` server has a plan, without a run, and an agent that got one reads it again every 5 minutes.
