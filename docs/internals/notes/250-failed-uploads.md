# #250 Failed uploads fail a sync push

## What the PRD said

§7.9.5 said a file over 5 GiB, or one that changed while it was read, is left out of a push with a warning, and its previous version stays. It didn't say what happens when a file's upload fails for another reason.

## What was done

A push told a file had changed whenever its upload ended before the whole file was read, so an upload that failed early (object storage unreachable, or a connection dropped part way) left the file out with the "changed while it was pushed" warning and the push succeeded without it. A final push at stop or terminate then released the lease as pushed. Now only a file read to its end with a different size or content than was hashed, or one that went, counts as changed. Any other failed upload, and an upload answered as a success before the file was sent whole, fails the push, which stores no manifest, so a final push is retried and then keeps the lease, unpushed, as any failed push does. §7.9.5 says so.

The push also read how much of the file was sent, and its hash, while the HTTP transport could still be reading the file after a request that failed or was answered early. The count and hash are now taken under a lock that also ends the reading (#248).

## Why

The lead filed #250 from #248's load runs, where pushes under ephemeral port exhaustion succeeded with no files and only warnings, and chose that a transport or HTTP failure fails the push and only a real change in size or hash counts as changed.
