# #526 Keep what a failed create may have made

## What the PRD said

A volume or snapshot whose create the provider answered with a failure was dropped, since a failure was taken to mean that nothing was made (§7.9.3, §7.29).

## What was done

An ordinary failure now keeps it as `lost`. Only a failure that is sure to have made nothing drops it: a provider that couldn't be started or doesn't support the mode, a script's new exit status 73 with nothing on stdout (§7.3.1), and an OpenTofu module that never got to its `apply`, or whose `apply` stored a state that shows nothing made (§7.3.2). For that, a create of a volume or a snapshot is planned first and its plan applied. A delete without an id goes by the labels. The Docker example exits 73 only before it asks Docker to make anything, since no error of the `docker` command surely means that nothing was made, and keeps an `.owner` file beside each bind folder, so that it deletes only folders of its own. A `lost` one without an id doesn't count toward storage while it is deleted (§7.21.1, §7.29). The upgrade doesn't clear existing marks or reclassify existing lost rows; normal retries, expiry, deletion and offboarding still apply.

Left as it is: when a cloud made the volume, but its answer never reached OpenTofu, the state is empty and the volume is still dropped. An admin has to look in the cloud's console for it, by its labels. A retry that makes a second volume is #527, OpenTofu state without a row is #528, and the expiry of lost snapshots is #529.

## Why

The user decided both: a script can make a volume, fail on a later step and exit 1, and the volume then cost money with nobody seeing it; and OpenTofu's state is trusted, since the usual cause of an empty one is a refusal, such as a full quota, which should leave nothing behind.
