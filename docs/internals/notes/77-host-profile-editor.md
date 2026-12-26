# #77 Host profile editor

## What the PRD said

§14.9 sketched the editor for one profile, with relays, injected credentials and secrets among its fields. It said nothing of a list, of making or deleting a profile, or of what publishing asks.

## What was done

`/admin/host-profiles` lists the profiles, `/new` makes one, and a profile's page edits, renames, publishes and deletes it. It has every field a profile can set today. §14.9 describes them.

The page shares its fields and script with the template editor. Only its publish dialog differs: it lists each change with its value before and after and says how many hosts it reaches, because a version applies to all of them at once.

Relays, injected credentials and secrets aren't there, since a profile refuses those fields until their features exist.

An older version can't be opened from the list of versions. `tidepool host-profiles show --version` prints one.

The template editor saves without its script, by comparing each field with its default. The host profile editor refuses to: a default changed since the page was made would fix the old value on every host of the profile.

A save names the version and the name that the page showed. A rename makes no version, so the version alone let an old page undo one.

A save also names the fields the page has. One added by an upgrade while the page was open stays inherited instead of being saved as empty or off.

Shared with the template editor: a number such as `010` is saved as `10`, a spec that can't be written is refused instead of read as one that sets nothing, a field can be fixed at its default, Back no longer shows edits that aren't counted, and fields with an error are focused and say why to screen readers.

## Where it differs from the drawing

- The number of hosts isn't a link, as the hosts list has no filter by profile.
- It has every field a profile can set, so more than drawn, and short notes where a field needs another one.

## Why

The user picked the compact card of labelled rows from three drawn variants.
