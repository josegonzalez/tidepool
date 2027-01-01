# #450 Renames and unknown fields in the template editor

## What the PRD said

§14.5 said that the template editor posts the version it was loaded from. It said nothing of the name, or of fields that this version of Tidepool doesn't know.

## What was done

The editor works as the host profile editor does (#77). It sends the name that the page showed, renames only when the admin changed it, and refuses the save when the template has another name by now. Fields that publishing removes are named on the page and in the dialog. A refused save also keeps the choice to apply policy changes. §14.5 says so.

A page that was open during the upgrade doesn't send the name it showed. It can still publish under the name it has, but can't rename. Where publishing would remove unknown fields, which such a page doesn't say, the save is refused once and the page that answers names them. The host profile editor never had such a page.

A page that could only rename, as the configuration file hid the template, sends no fields. When the template can be published again, such a save renames it and leaves its fields alone. Before, it was refused and showed the fields empty. The other way round, a page with fields whose template the configuration file hides by now is refused with what was typed. Before, what was typed was lost and the save looked done.

Both editors show what can't be seen in an unknown field's name as an escape (§7.15.4).

## Why

A rename makes no version, so the check on the version alone let an old page undo one. Publishing dropped an unknown field while the dialog said that nothing changed.

## What stays

The API and `tidepool templates edit` rename without asking which name was there, as such a call says only what the new name is.
