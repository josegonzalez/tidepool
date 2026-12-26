# #272 add CLI commands for a user's SSH keys

## What the PRD said

§7.23 listed `keys add`, `keys list` and `keys rm` for the user's SSH keys, and §7.26.2 said users upload keys with `tidepool keys add`. The CLI's `keys` group is the admins' CA and OIDC key commands. §7.26.3 said that API tokens, which the CLI uses, can't change SSH keys.

## What was done

The user's commands are `ssh-keys list`, `ssh-keys add` and `ssh-keys rm`, and the admins' `keys` commands stay as they are. `add` and `rm` finish on the Account page's SSH keys tab: they check the key or find it, open the page, and wait until the list of keys shows the change. `add` refuses a private key, and no request of either command carries a key. A private key given as the argument itself is refused by a look at the raw arguments in `Run`, before the flags are parsed, as the parser's errors repeat what it can't read. §7.23 and §7.26.2 are updated.

A token limited to certain servers lists the account's keys, as `GET /api/me/keys` already allowed. §7.26.3 limits such a token's servers and registered hosts and said nothing of the account's own data, which it now does.

## Why

A token that could add an SSH key would leave whoever stole it a way in after it expired or was revoked. The user chose to keep the rule and finish in the browser, over letting tokens change keys or an approval page like `tidepool login`'s. The commands therefore can't be used by scripts.

The user pastes the key rather than finding it filled in, since a link that fills in a key could be sent to someone with the sender's key in it.
