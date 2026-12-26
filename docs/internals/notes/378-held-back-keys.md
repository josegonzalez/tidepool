# #378 Letting held-back keys in without the control server

## What the PRD said

§7.12 said that the agent reads its plan again until it could set the account's login shell, and holds the keys back until then (#346).

## What was done

A worker of the agent's own sets the login shell and then lets the keys in. It runs apart from the plans and the tunnel, and tries again with the agent's backoff.

A new plan takes away what it doesn't give before anything else, and doesn't wait for a login shell that is still being set for an earlier plan. The worker goes on with the newest plan.

An agent that starts reads the keys that were held back from the account's keys file, and lets them in the same way, with the options they had. It adds none, so a key that only the interrupted plan had comes with the next plan. Where the account doesn't exist, the keys stay held back.

PRD section updated: §7.12.

## Why

Direct access is there for when the control server is away. Keys that were held back stayed so until it was back, although nothing but the shell was missing.

Setting the shell can take two minutes when the account files are locked, and a plan that takes a key away waited for as long before it ended the sessions.
