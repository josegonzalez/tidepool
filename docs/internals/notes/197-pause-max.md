# #197 Keep pause.max within pause.max_total

## What the PRD said

§7.8 said a pause with no expiry or duration lasts the template's longest pause (`pause.max`), and that a pause past `pause.max_total` in the lifetime or the month is refused, not shortened. Nothing kept `pause.max` within `pause.max_total`, so with `pause: {max: 1d, max_total: 12h}` a pause with no duration was always refused for a non-admin, while the server page's hint said to leave the duration empty for all of it.

## What was done

Saving a template version through the API or the editor, where pausing is allowed, refuses a `pause.max` larger than `pause.max_total` (inherited values count), as a `pause.max` field error. Only saving checks it: settings are resolved when read, so a version saved before the rule still loads, is usable, and can be renamed without publishing a new version. Declared templates and the configuration's `defaults` aren't checked, so a configuration that passed before still starts.

A pause with no expiry or duration now asks for as long as is allowed: the smaller of `pause.max` and what `pause.max_total` leaves of the lifetime and of the current month (the month only when the pause would end within it, since only its part of the month counts), in whole seconds. When nothing is left it is refused with the `pause.max_total` problem, which now says "0s" rather than "off" for nothing left. An explicit expiry or duration past what is left is still refused. An admin's pause with neither still asks for the full `pause.max`, and passes `pause.max_total` as an override.

The server page's hint, the API description and the CLI's `pause --for` help say an empty duration pauses for as long as is allowed.

PRD sections updated: §7.2, §7.8, §13.2 and §14.3.

## Why

The lead chose both fixes the issue offered: refuse such templates when saved, and clamp an empty-duration pause for versions saved before, and in general, so leaving the duration empty never asks for more than the totals allow. Admins keep asking for the full longest pause, as their pauses already pass the limits as overrides.
