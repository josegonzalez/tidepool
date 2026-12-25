# #255 Sync uploads are retried, and a slow push waits for its measurement

## What the PRD said

§7.9.5 said a file that changed while it was read is left out of a push with a warning, that only a file whose size or content changed, or that went, counts as changed, and that any other failed upload fails the push. It said PUTs wait while URLs expired before a measurement accounted for them, and that a batch past a limit is refused with `409 sync_limit`, which is also what a presign made while the home waited to be measured got.

## What was done

A file that only grew since it was hashed was never left out: it is pushed as it was when hashed, with no warning, and §7.9.5 now says so. A file that can't be read any more while it is sent is left out with a warning, as one that changed, instead of failing the push. The final push before a stop or terminate still fails on such a file, since no later push would take it: the server keeps the lease, unpushed, and the final push's retries and hold apply.

An upload that fails is tried again at most twice for a file: once with new URLs when object storage refuses its URL with `403`, as it does a URL that expired while the files before it were sent (the rest of the batch's URLs are signed again with it), and once when the upload failed before any of the file was sent. After that the push fails as before.

A push whose uploads took longer than the 5 minutes its URLs live could not finish, whatever it retried: once a URL presigned for the home has expired unmeasured, the control server gives no new PUT URL until its sweep has measured the home, and it answered `409 sync_limit`, which failed the push. That rule is unchanged, and no PUT is presigned while the home is unmeasured. The answer is now `429 sync_unmeasured` with a `Retry-After` of the time until the next sweep is due, a minute after the last ended, from 1 second to a minute, and a minute while a sweep runs. The agent already asks again after a `429` from the sync routes, 8 asks at most with 7 waits between them, each the longer of the `Retry-After` and its own backoff, so a slow push goes on once the home is measured, and when the sweep keeps failing the push fails after those asks. Every other limit still answers `409 sync_limit`. §7.9.5 and `api/openapi.yaml` say so.

## Why

The lead filed #255 from the review of #254. While implementing it the control server's rule on unmeasured homes turned out to refuse the new URLs a retry asks for; the lead chose to answer that one case with `429` and `Retry-After` and to leave the rule itself alone, since it is what keeps unmeasured uploads from growing storage. The lead also chose that a final push fails on a file it can't read.
