# #115 Keep OpenTofu plugin socket paths short

## What the PRD said

§7.3.1 and §7.3.2 said each call runs in a working directory of its own under `<data_dir>/provider-runs`, which is also its `HOME` and `TMPDIR`, without saying how it is named. The runners named it `<provider name>-<26 random characters>`. Provider plugins built on go-plugin make their Unix socket in `PLUGIN_UNIX_SOCKET_DIR`, or else in `TMPDIR`, and a socket's path is at most 103 bytes on macOS and 107 on Linux. With a provider name of 64 characters and `data_dir=/data` the path was about 129 bytes, and every call failed in OpenTofu with "Unrecognized remote plugin message". The PRD didn't list `PLUGIN_UNIX_SOCKET_DIR` among the variables Tidepool sets.

## What was done

A call's working directory, for scripts and OpenTofu alike, is named with 8 random characters and keeps mode 0700; the provider's name stays in the call's errors and in `TIDEPOOL_PROVIDER`. Each OpenTofu call also gets a socket folder of its own, made with mode 0700 in the server's temporary folder (`TMPDIR`, `/tmp` in the container) and removed with the working directory, also when the call fails; `PLUGIN_UNIX_SOCKET_DIR` points at it. The socket path no longer depends on `storage.data_dir`, so any `data_dir` works. Before OpenTofu runs, the call still checks that a plugin's socket (`plugin` and up to 10 digits) fits in that folder, and otherwise fails with a `start` error naming `TMPDIR`; that only happens when the temporary folder's own path is absurdly long. The module copy keeps a file runnable by its owner (mode 0700) when the owner could run the original, so a plugin shipped in the module's `terraform.d/plugins` can start; every other file is still 0600.

`PLUGIN_UNIX_SOCKET_DIR` is reserved like Tidepool's other OpenTofu variables, so no provider can set or pass it. That includes declared script providers, which could set it before; a configuration file that does is now refused at load, a compatibility change.

§7.3.1, §7.3.2 and §7.25.1 are updated, and the OpenTofu Docker example's test no longer sets `PLUGIN_UNIX_SOCKET_DIR` itself.

## Why

The issue asked for a short random folder name and a short private socket folder per call, so the path fits whatever `data_dir` is. The working directory alone can't promise that, since its length follows `data_dir`, so the sockets get their own folder in the temporary folder, as go-plugin itself would use without the variable. A 0700 folder inside the sticky `/tmp` is safe for sockets: only the server's user can enter it, so no other user can reach or replace a socket, and nothing is run from it. A crash can leave an empty socket folder behind in the temporary folder, which, unlike `provider-runs`, isn't cleared at startup; that is a few bytes and harmless. The length check stays as a backstop with a clear error, easier to act on than OpenTofu's. The module copy dropped every execute bit, which kept a module's own plugins from running; the test with a plugin needed that fixed, and modules may ship plugins that way. Reserving the variable for both provider types follows the existing rule that `env` can't name the variables Tidepool sets for OpenTofu.
