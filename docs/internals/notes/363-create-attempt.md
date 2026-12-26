# #363 Tie an agent's reports to its create attempt

## What the PRD said

A retried create adopts the instance the provider's `list` finds with the server's labels (§7.4). It didn't say what holds when that instance isn't the one whose agent has bootstrapped so far. §7.9.5 said an earlier instance's certificate ends as the new one's agent joins, but not what becomes of a request that was under way.

## What was done

Each create attempt labels its instance with `tidepool.attempt`, the id of the attempt's join token. An attempt that finds an instance reads the label and does what a recorded create does: a bootstrap and a restore that came from another attempt's agent are forgotten, and that agent's certificates are revoked at once, without waiting for the new one's to join. The server's other unused join tokens are revoked with them, so an attempt after the found one's can't bring in its own instance later. When neither the found attempt's join token nor a certificate that comes from it works any more, the server fails with a message that says so, instead of waiting for an agent that can't connect.

An agent's certificate is checked as its request begins, before the body has arrived. A report of a restore or a push, taking the write lease, asking for URLs to write the home, and getting a bootstrap run now check it again in the transaction that records them, and answer `401 invalid_certificate` when another agent has replaced this one. A certificate that was only renewed still counts, as its agent is the same, for as long as the one it was renewed to does.

§7.1.4, §7.4 and §7.9.5 are updated.

## Why

The join token was already what a recorded create goes by, and the agent's certificate comes from it. A label needs no change to the provider contract, as providers already store the ones they are given and return them from `list`.

## What is left

An instance without the label, or whose label names no join token of the server's, is adopted as before: nothing is forgotten until its agent joins. That is one made before this change, or by a provider that doesn't return every label.

URLs to write the home that an earlier instance's agent was given stay valid until they expire (§7.9.5), as with any agent whose certificate is revoked.
