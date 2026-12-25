# #72 Host profiles, enrollment and labels

## What the PRD said

§7.35.2 listed a host profile's fields and said profiles are versioned like templates, with a `host_defaults` block every profile inherits from, but not where the session limits, previews, recording retention and jobs fields inherit from, how profiles are named, renamed or deleted, or what the CLI for them is. §7.26.4's `enroll_hosts` named profiles by name. §10.1's `hosts` table had no SSH port, no agent version and a `name` unique across every host, deregistered ones included, and `host_profiles` had no timestamps.

## What was done

Host profiles follow templates (§7.28): a version stores only the fields set, and the profile in effect is worked out on read from `host_defaults`, the defaults block's `sessions` and `previews`, `retention.recordings` and the defaults block's `jobs.max_runtime`, with `jobs.allowed` defaulting to `true`. `description` is part of the spec, as a template's is. `relay_selector`, `injected_credentials` and `secret_refs` are left to the features that use them (#122, #124 and host secrets), and until then a spec naming them is refused. That holds for a `null` or empty value too, which a template's spec still ignores. Names follow templates' rules; a profile can be renamed, and one a live host or a usable join token names can't be deleted (`409 profile_in_use`); `hosts.profile_id` has no foreign key, so a deregistered host keeps the id of a profile deleted since. Admins manage profiles with `/api/admin/host-profiles` and `tidepool host-profiles`, which §7.23's table now lists.

The CLI refuses a `--spec-file` that is empty, only comments or several documents, for templates too: each was read as `{}` or cut to its first document, and publishing `{}` to a host profile clears its settings on every host at once.

Permission sets name host profiles by id, as they do templates since #102, so a rename doesn't change whom an `enroll_hosts` entry covers. Migration 0048 takes names out of stored sets as migration 0006 did for templates. Hosts get `port` (default 22), `agent_version` and `updated_at`, and a host's name is unique only among live hosts, so a deregistered host's name can be used again. The relay and discovery columns are created now, unused, so #122 and #123 need no migration of `hosts`.

§7.35.2, §7.26.4, §7.23, §10.1 and §13.13 are updated.

## Why

The lead approved the design. Storing profile ids in permission sets was the lead's call: a rename must not change scope. Leaving the later features' spec keys out keeps a spec from holding settings nothing applies yet.
