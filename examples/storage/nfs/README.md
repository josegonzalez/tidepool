# NFS network homes

These scripts give a template's servers network homes on an NFS server with Kerberos (PRD §7.9.6). Every server of a user mounts the same home, so two servers share it live.

## How it works

A template with `home.mode: network` names a mount script, an unmount script and the credentials they need. The agent runs the mount script as root at every boot, before it makes the user's account, and the unmount script before the server stops or is terminated. Each runs with the user's login (`TIDEPOOL_USER`), uid (`TIDEPOOL_UID`), gid (`TIDEPOOL_GID`), home path (`TIDEPOOL_HOME`), the server's id (`TIDEPOOL_SERVER_ID`), `TIDEPOOL_HOME_NEW` and `TIDEPOOL_HOME_CREDENTIALS` in its environment, for at most 2 minutes, retried as the template's `retries` say, with its output in the server's progress log.

`TIDEPOOL_HOME_CREDENTIALS` is a folder only root can read, with one file per credential the template names, holding the server owner's own value. The agent writes it before each script and removes it after. Here the one credential is `keytab`, the user's Kerberos keytab.

[`mount.sh`](mount.sh) puts the keytab where rpc.gssd finds it, as the user's client keytab and root's, and mounts the user's own export, `NFS_HOMES/<uid>`, at the home with `sec=krb5p`. The NFS server checks every request against the user's Kerberos principal and encrypts it. The first time, the script gives the home to the user with mode 0700, creates the `TIDEPOOL_HOME_NEW` file, which tells Tidepool the home is new, so the template's home files seed it, and writes a `.tidepool-home` marker last. A run that fails before the marker is taken up again by the next one. Once the marker is there, a home owned by anyone but the user is refused, as is a home that is a link. [`unmount.sh`](unmount.sh) unmounts the home and removes the client keytabs.

## Why each user has their own keytab

The agent and the scripts run as root, and whoever has root on a server can read anything the scripts can. A credential shared by every user, such as a machine keytab or an export mounted with `sec=sys` and `no_root_squash`, gives root on any server access to every user's home. With a keytab per user, root on a user's server reaches only that user's home. A server gets its owner's credentials only after it is claimed, never while it waits in a pool.

## Setting up

1. Give each user a Kerberos principal, such as `jose@EXAMPLE.COM`, and export a keytab for it:

   ```sh
   kadmin -q "addprinc -randkey jose@EXAMPLE.COM"
   kadmin -q "ktadd -k jose.keytab jose@EXAMPLE.COM"
   ```

   The NFS server must map the principal to the user's Tidepool uid (in `idmapd.conf`, or with your directory). Users are numbered from `users.uid_base` (10000 by default); keep that range free on the NFS server.

2. Make a folder per user on the NFS server, named by the user's uid, owned by their uid and gid, with mode 0700 (`install -d -m 0700 -o 10001 -g 10001 /export/tidepool-homes/10001`), and export the parent with Kerberos and root squashed, for example in `/etc/exports`:

   ```
   /export/tidepool-homes 10.0.0.0/16(rw,sync,no_subtree_check,sec=krb5p,root_squash)
   ```

3. Set each user's keytab as their `keytab` home credential, on the user's admin page, with the API (`PUT /api/users/{id}/home-credentials/keytab`), or with the CLI:

   ```sh
   tidepool home-credentials set jose keytab --file jose.keytab
   ```

   Values are encrypted at rest with the providers' environment key, and never shown again; an admin can only replace or remove them. A server whose owner has no keytab set fails its network home mount at once, or gets a temporary home under `unreachable: local`.

4. Make sure the template's image has the NFS client and rpc.gssd (`nfs-common` on Debian and Ubuntu, `nfs-utils` on Fedora and RHEL), with rpc.gssd running, and that `/etc/krb5.conf` names your realm. Turn off machine credentials in `/etc/nfs.conf`, so root mounts with the user's keytab rather than the host's:

   ```ini
   [gssd]
   use-machine-creds=0
   ```

5. Edit the variables at the top of `mount.sh`: `NFS_SERVER`, `NFS_HOMES` and `NFS_OPTIONS`.

6. Set the template's storage settings, pasting the scripts in the template editor's Network home row or in the configuration file:

   ```yaml
   templates:
     - name: go-dev
       home:
         mode: network
         second_server: require_network
       home_network:
         unreachable: fail
         credentials: [keytab]
         mount_script: |
           #!/bin/sh
           # the contents of mount.sh
         unmount_script: |
           #!/bin/sh
           # the contents of unmount.sh
   ```

`unreachable` says what happens when the mount script keeps failing, as when the NFS server is down: `fail` (the default) fails the server's bootstrap, and `local` gives the server a temporary home on its own disk instead, with a warning in every session and on the server's page. What the user saves in a temporary home isn't in their network home; the next start tries the network home again.

## Things to know

The server's own uids and gids are Tidepool's, the same on every server, so files keep their owners.

Network homes aren't Tidepool volumes: they don't count toward the storage quota, aren't snapshotted, and aren't deleted when a user is. Size, quotas and backups are the NFS server's to manage. When a user leaves, remove their principal and their export folder yourself.

Performance is best effort. Heavy builds belong on the server's data volume (`/workspace`), not in the home.

Tests: `test/bats/storage-examples.bats` runs the scripts with fake `mount`, `umount`, `mountpoint` and `chown` commands (`mise run test:bats`).
