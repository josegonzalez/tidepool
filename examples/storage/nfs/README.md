# NFS network homes

These scripts give a template's servers network homes on an NFS export (PRD §7.9.6). Every server of a user mounts the same home, so two servers share it live.

## How it works

A template with `home.mode: network` names a mount script and an unmount script. The agent runs the mount script as root at every boot, before it makes the user's account, and the unmount script before the server stops or is terminated. Each runs with the user's login (`TIDEPOOL_USER`), uid (`TIDEPOOL_UID`), gid (`TIDEPOOL_GID`), home path (`TIDEPOOL_HOME`), the server's id (`TIDEPOOL_SERVER_ID`) and `TIDEPOOL_HOME_NEW` in its environment, for at most 2 minutes, retried as the template's `retries` say, with its output in the server's progress log.

[`mount.sh`](mount.sh) mounts the export once per server at `/run/tidepool-nfs`, makes the user's folder there the first time, named by uid and owned by the user with mode 0700, and bind-mounts it at the home. When it makes the folder it creates the `TIDEPOOL_HOME_NEW` file, which tells Tidepool the home is new, so the template's home files seed it. [`unmount.sh`](unmount.sh) unmounts the home and then the export.

## Setting up

1. Export a folder from your NFS server to the networks your servers are on, for example in `/etc/exports`:

   ```
   /export/tidepool-homes 10.0.0.0/16(rw,sync,no_subtree_check,no_root_squash)
   ```

   The script runs as root and makes each user's folder and gives it to the user, so the export needs `no_root_squash`. If your policy forbids that, make each user's folder on the NFS server yourself, named by the user's uid and owned by their uid and gid, and the script only mounts it.

2. Make sure the template's image has the NFS client (`nfs-common` on Debian and Ubuntu, `nfs-utils` on Fedora and RHEL), or install it in the template's setup script, which runs before the mount script on a new server.

3. Edit the variables at the top of `mount.sh`: `NFS_EXPORT` is your export, and `NFS_OPTIONS` the mount options.

4. Set the template's storage settings, pasting the scripts in the template editor's Network home row or in the configuration file:

   ```yaml
   templates:
     - name: go-dev
       home:
         mode: network
         second_server: require_network
       home_network:
         unreachable: fail
         mount_script: |
           #!/bin/sh
           # the contents of mount.sh
         unmount_script: |
           #!/bin/sh
           # the contents of unmount.sh
   ```

`unreachable` says what happens when the mount script keeps failing, as when the NFS server is down: `fail` (the default) fails the server's bootstrap, and `local` gives the server a temporary home on its own disk instead, with a warning in every session and on the server's page. What the user saves in a temporary home isn't in their network home; the next start tries the network home again.

## Things to know

The server's own uids and gids are Tidepool's, the same on every server, so files keep their owners. Users are numbered from `users.uid_base` (10000 by default); keep that range free on the NFS server.

Network homes aren't Tidepool volumes: they don't count toward the storage quota, aren't snapshotted, and aren't deleted when a user is. Size, quotas and backups are the NFS server's to manage.

Performance is best effort. Heavy builds belong on the server's data volume (`/workspace`), not in the home.

Tests: `test/bats/storage-examples.bats` runs the scripts with fake `mount`, `umount`, `mountpoint` and `chown` commands (`mise run test:bats`).
