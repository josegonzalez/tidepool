# JuiceFS network homes

These scripts give a template's servers network homes on a [JuiceFS](https://juicefs.com) volume, which keeps its data in object storage and its metadata in a database such as Redis or PostgreSQL (PRD §7.9.6). Every server of a user mounts the same home, so two servers share it live, in any provider and region that reaches the volume's metadata engine and object storage.

## How it works

A template with `home.mode: network` names a mount script and an unmount script. The agent runs the mount script as root at every boot, before it makes the user's account, and the unmount script before the server stops or is terminated. Each runs with the user's login (`TIDEPOOL_USER`), uid (`TIDEPOOL_UID`), gid (`TIDEPOOL_GID`), home path (`TIDEPOOL_HOME`), the server's id (`TIDEPOOL_SERVER_ID`) and `TIDEPOOL_HOME_NEW` in its environment, for at most 2 minutes, retried as the template's `retries` say, with its output in the server's progress log.

[`mount.sh`](mount.sh) mounts the volume once per server at `/run/tidepool-juicefs`, makes the user's folder under `homes/` the first time, named by uid and owned by the user with mode 0700, and bind-mounts it at the home. When it makes the folder it creates the `TIDEPOOL_HOME_NEW` file, which tells Tidepool the home is new, so the template's home files seed it. [`unmount.sh`](unmount.sh) unmounts the home and then the volume, which writes what JuiceFS still holds in its buffers.

## Setting up

1. Make a JuiceFS volume once, from any machine with the `juicefs` client, for example:

   ```sh
   juicefs format --storage s3 --bucket https://tidepool-homes.s3.us-east-1.amazonaws.com \
     redis://juicefs.example.com:6379/1 tidepool-homes
   ```

2. Make sure the template's image has the `juicefs` client and FUSE, or install them in the template's setup script, which runs before the mount script on a new server. The server must be able to use FUSE: a VM can, and a container needs `/dev/fuse` and the `SYS_ADMIN` capability.

3. Put the metadata engine's password in `/etc/tidepool/juicefs.password` on the server, mode 0600 and owned by root, from the image or the setup script, rather than in the URL: the scripts are kept in the template, which admins can read. Object storage keys are kept in the volume's metadata by `juicefs format`.

4. Edit the variables at the top of `mount.sh`: `JFS_META_URL` is your metadata engine's URL without its password, and `JFS_CACHE_DIR` the local cache folder.

5. Set the template's storage settings, pasting the scripts in the template editor's Network home row or in the configuration file:

   ```yaml
   templates:
     - name: go-dev
       home:
         mode: network
         second_server: require_network
       home_network:
         unreachable: local
         mount_script: |
           #!/bin/sh
           # the contents of mount.sh
         unmount_script: |
           #!/bin/sh
           # the contents of unmount.sh
   ```

`unreachable` says what happens when the mount script keeps failing, as when the metadata engine is down: `fail` (the default) fails the server's bootstrap, and `local` gives the server a temporary home on its own disk instead, with a warning in every session and on the server's page. What the user saves in a temporary home isn't in their network home; the next start tries the network home again.

## Things to know

The server's own uids and gids are Tidepool's, the same on every server, so files keep their owners.

Network homes aren't Tidepool volumes: they don't count toward the storage quota, aren't snapshotted, and aren't deleted when a user is. Size, quotas (`juicefs quota`) and backups are yours to manage.

Performance is best effort. JuiceFS caches reads locally, but heavy builds belong on the server's data volume (`/workspace`), not in the home.

Tests: `test/bats/storage-examples.bats` runs the scripts with fake `juicefs`, `mount`, `umount`, `mountpoint` and `chown` commands (`mise run test:bats`).
