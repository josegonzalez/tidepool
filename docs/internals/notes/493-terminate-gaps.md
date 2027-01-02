# #493 Gaps at the end of a terminate

## What the PRD said

A terminate detaches the server's volumes (§7.4.5), without a word on one that moved to another server meanwhile or on when the provider's state is deleted. Only templates kept a provider from being deleted (§7.25.1, §13.8). What a create or start answers while the owner's home is being changed or restored wasn't said (§7.9.4); it was a failure of the server.

## What was done

A terminate, a cleanup and a removal leave a volume that left the server alone. They also wait for an owner's detach that is under way, as a second one could reach the provider once a create had the volume. The stored state is deleted with the last write, as a removal did already. A provider that something it made needs isn't deleted: servers, volumes, snapshots, and instances an admin asked to destroy. A volume or snapshot that it said it can't delete doesn't count, and is named instead. A create, a refill of a warm pool and an adoption look for the provider again as they record the server, and so do a snapshot, a restore, a delete of a volume or snapshot and a destroy of an orphan that somebody asks for. The deletes that Tidepool starts itself, at an expiry or a user's offboarding, don't: they fail where an admin sees them. A refused delete of a provider names the templates and the rest together. A busy home is a conflict with its reason, in the API, the pages and the gateway. An owner can't attach a volume to, or detach one from, a claimed server whose volumes are still to be attached: with a provider that stops supporting volumes in that moment, its start could have freed a volume that was attached.

Left as it is: a declared provider that hides a database one of the same name still gets the calls for what that one made, which is the second part of #493. Until then the refusal says to take the declared one out of the file first, and a server that ends at the wrong provider leaves its own provider's state. Which provider is asked is looked up at each call, so when the declared one is taken out of the file, and the file reloaded, while a terminate's last `status` is under way, the state of the provider in the database is deleted although only the declared one was asked. That is open until the second part keeps to one provider from the first call to the end. An owner can start a server while its volume is being detached (#536). A server whose provider was deleted before this is #532, and OpenTofu state without a row #528. An instance whose labels were changed isn't found by `list`, so when `status` wrongly says it is gone, the first attempt doesn't say that it is still listed.

## Why

The user decided that servers, volumes and snapshots all keep a provider: each costs money, and nothing else can reach it at the provider. What a provider can't delete doesn't, since that provider could never be deleted otherwise.
