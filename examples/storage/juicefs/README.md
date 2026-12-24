# JuiceFS network homes

These scripts give a template's servers network homes on [JuiceFS](https://juicefs.com) volumes, which keep their data in object storage and their metadata in a database such as Redis or PostgreSQL (PRD §7.9.6). Every server of a user mounts the same home, so two servers share it live, in any provider and region that reaches the volume's metadata engine and object storage.

## How it works

A template with `home.mode: network` names a mount script, an unmount script and the credentials they need. The agent runs the mount script as root at every boot, before it makes the user's account, and the unmount script before the server stops or is terminated. Each runs with the user's login (`TIDEPOOL_USER`), uid (`TIDEPOOL_UID`), gid (`TIDEPOOL_GID`), home path (`TIDEPOOL_HOME`), the server's id (`TIDEPOOL_SERVER_ID`), `TIDEPOOL_HOME_NEW` and `TIDEPOOL_HOME_CREDENTIALS` in its environment, for at most 2 minutes, retried as the template's `retries` say, with its output in the server's progress log.

`TIDEPOOL_HOME_CREDENTIALS` is a folder only root can read, with one file per credential the template names, holding the server owner's own value. The agent writes it before each script and removes it after. Here they are `meta_url`, the user's volume's metadata URL without its password, and `meta_password`, its password.

[`mount.sh`](mount.sh) mounts the user's own volume at the home, passing the password in `META_PASSWORD` so it stays out of the process list. The first time, it gives the home to the user with mode 0700, creates the `TIDEPOOL_HOME_NEW` file, which tells Tidepool the home is new, so the template's home files seed it, and writes a `.tidepool-home` marker last. A run that fails before the marker is taken up again by the next one. Once the marker is there, a home owned by anyone but the user is refused, as is a home that is a link. [`unmount.sh`](unmount.sh) unmounts the volume, which writes what JuiceFS still holds in its buffers.

## Why each user has their own volume

The agent and the scripts run as root, and whoever has root on a server can read anything the scripts can. A credential shared by every user, such as one volume holding every home, gives root on any server access to every user's home. With a volume per user, each with its own metadata database and password and its own object storage key, root on a user's server reaches only that user's home. A server gets its owner's credentials only after it is claimed, never while it waits in a pool.

## Setting up

1. Give each user a metadata database that no other user's credentials can reach: a PostgreSQL or MySQL database of their own, owned by a role of their own with its own password and no rights on anyone else's, or a Redis instance of their own with its own `requirepass`. For PostgreSQL, for example:

   ```sql
   CREATE ROLE home_jose LOGIN PASSWORD '...';
   CREATE DATABASE home_jose OWNER home_jose;
   REVOKE ALL ON DATABASE home_jose FROM PUBLIC;
   ```

   Don't give users database numbers on one shared Redis server. Database numbers aren't a boundary on their own: any client that can sign in can `SELECT` another database. Redis ACLs can limit `SELECT` to one database (`+select|7`), but every connection starts in database 0 without a `SELECT`, so whatever lives there stays reachable to every user, and one ACL mistake opens every other user's metadata to root on any user's server.

2. Make a JuiceFS volume per user on their database, from any machine with the `juicefs` client, each with its own object storage bucket or prefix and key, for example:

   ```sh
   META_PASSWORD="$(cat jose.password)" juicefs format --storage s3 \
     --bucket https://tidepool-homes.s3.us-east-1.amazonaws.com/jose \
     --access-key "$JOSE_KEY_ID" --secret-key "$JOSE_SECRET" \
     postgres://home_jose@pg.example.com:5432/home_jose home-jose
   ```

   `juicefs format` keeps the object storage key in the volume's metadata, so the key is as safe as the metadata password. Scope each key to its own user's bucket or prefix.

3. Set each user's `meta_url` and `meta_password` home credentials, on the user's admin page, with the API (`PUT /api/users/{id}/home-credentials/{name}`), or with the CLI:

   ```sh
   printf %s 'postgres://home_jose@pg.example.com:5432/home_jose' | tidepool home-credentials set jose meta_url --file -
   tidepool home-credentials set jose meta_password --file jose.password
   ```

   Values are encrypted at rest with the providers' environment key, and never shown again; an admin can only replace or remove them. A server whose owner hasn't both set fails its network home mount at once, or gets a temporary home under `unreachable: local`.

4. Make sure the template's image has the `juicefs` client and FUSE, or install them in the template's setup script, which runs before the mount script on a new server. The server must be able to use FUSE: a VM can, and a container needs `/dev/fuse` and the `SYS_ADMIN` capability.

5. Edit `JFS_CACHE_DIR` at the top of `mount.sh` if the local cache belongs elsewhere.

6. Set the template's storage settings, pasting the scripts in the template editor's Network home row or in the configuration file:

   ```yaml
   templates:
     - name: go-dev
       home:
         mode: network
         second_server: require_network
       home_network:
         unreachable: local
         credentials: [meta_url, meta_password]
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

Network homes aren't Tidepool volumes: they don't count toward the storage quota, aren't snapshotted, and aren't deleted when a user is. Size, quotas (`juicefs quota`) and backups are yours to manage. When a user leaves, destroy their volume and revoke its keys yourself.

Performance is best effort. JuiceFS caches reads locally, but heavy builds belong on the server's data volume (`/workspace`), not in the home.

Tests: `test/bats/storage-examples.bats` runs the scripts with fake `juicefs`, `mount`, `umount`, `mountpoint` and `chown` commands (`mise run test:bats`).
