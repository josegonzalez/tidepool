# #486 Mark a create only once the provider is asked

## What the PRD said

One the provider was never asked to make is dropped, and one it may have made is kept as `lost` (§7.9.3, §7.29). The code noted that it was asked before the call, so an attempt that failed on its way there, for example because the provider's state couldn't be read, left a `lost` entry for something nobody had asked for.

## What was done

The mark (`create_called_at`) is written as the last thing before the provider is called, once the resource is held, its state is read and there is a provider to call, and only on a row that is still `creating`. Without it the provider isn't called. Only the first call's own answer takes it back, when that is sure to have made nothing. A create that probes a degraded provider does the same. An attempt that fails after the row was completed leaves it as it is.

Every moment at which an attempt can stop or fail, and what is there then:

| Moment | Mark | OpenTofu state | At the provider | What the owner sees in the end | Test |
| --- | --- | --- | --- | --- | --- |
| Before the provider is asked | no | none | nothing | nothing is left | `TestUnaskedMakesNothing`, `TestNoProviderMakesNothing`, `TestCheckRunsLast` |
| The row is gone or completed before the provider is asked | as it was | as it was | as it was, it isn't asked | no change | `TestOnlyWhatIsBeingMadeIsAsked` |
| OpenTofu's plan fails or is stopped | taken back | inputs only | nothing | nothing is left | `TestMarkAroundAPlan`, `TestUntouched` |
| The server is killed after the mark, before the script or the `apply` starts | yes | inputs only | nothing | `lost`, unless a retry makes it | `TestMarkAroundAPlan`, `TestMarkOutlivesLaterFailures` |
| The call fails, times out or is cut short while it makes it | yes | what was written | may be there | `lost`, unless a retry makes it | `TestFailureKeepsWhatMayExist`, `TestUntouched` |
| The call says that it made nothing | taken back | deleted | nothing | nothing is left | `TestFailureKeepsWhatMayExist`, `TestUntouched` |
| The mark can't be taken back | yes | deleted | nothing | `lost` | `TestMarkThatCantBeTakenBack` |
| It was made, but its answer can't be read or recorded | yes | there | there | `lost`, unless a retry makes it | `TestVolumeCreateWithoutOutputs`, `TestMadeButNotRecorded` |
| A later attempt isn't asked or makes nothing | the earlier one's | as the later one leaves it | may be there | `lost` | `TestMarkOutlivesLaterFailures` |
| A probe of a degraded provider fails | as for any call | as for any call | as for any call | `lost` only when it may be there | `TestProbeKeepsWhatMayExist` |
| Another attempt fails once it was completed | as it was | there | there | it stays available | `TestFailureKeepsWhatWasCompleted` |
| The job ends without its last attempt | as it was | as it was | as the mark says | `lost` with the mark, else nothing | `TestLostAfterAnUncertainAttempt` |

A `lost` copy of a home is deleted at the provider right away, as before. So a `lost` entry can stand for nothing, but what was made is never forgotten, apart from what #526 left as it is: a cloud that made the volume, but whose answer never reached OpenTofu.

## Why

A `lost` entry tells its owner that something may cost money and has to be looked after. One for something that was never asked for is a false alarm.
