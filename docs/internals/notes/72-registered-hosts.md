# #72 Host profiles, enrollment and labels

## What the PRD said

§7.35.2 listed a host profile's fields and said profiles are versioned like templates, with a `host_defaults` block every profile inherits from, but not where the session limits, previews, recording retention and jobs fields inherit from, how profiles are named, renamed or deleted, or what the CLI for them is. §7.26.4's `enroll_hosts` named profiles by name. §10.1's `hosts` table had no SSH port, no agent version and a `name` unique across every host, deregistered ones included, and `host_profiles` had no timestamps.

## What was done

Host profiles follow templates (§7.28): a version stores only the fields set, and the profile in effect is worked out on read from `host_defaults`, the defaults block's `sessions` and `previews`, `retention.recordings` and the defaults block's `jobs.max_runtime`, with `jobs.allowed` defaulting to `true`. `description` is part of the spec, as a template's is. `relay_selector`, `injected_credentials` and `secret_refs` are left to the features that use them (#122, #124 and host secrets), and until then a spec naming them is refused. That holds for a `null` or empty value too, which a template's spec still ignores. Names follow templates' rules; a profile can be renamed, and one a live host or a usable join token names can't be deleted (`409 profile_in_use`); `hosts.profile_id` has no foreign key, so a deregistered host keeps the id of a profile deleted since. Admins manage profiles with `/api/admin/host-profiles` and `tidepool host-profiles`, which §7.23's table now lists.

The CLI refuses a `--spec-file` that is empty, only comments or several documents, for templates too: each was read as `{}` or cut to its first document, and publishing `{}` to a host profile clears its settings on every host at once.

Permission sets name host profiles by id, as they do templates since #102, so a rename doesn't change whom an `enroll_hosts` entry covers. A set declared in the configuration file names them by name and follows the name, as it does for templates; a declared name that starts matching a profile is logged and audited as `permission_set.host_profile_match`. Migration 0048 takes names out of stored sets as migration 0006 did for templates. Hosts get `port` (default 22), `agent_version` and `updated_at`, and a host's name is unique only among live hosts, so a deregistered host's name can be used again. The relay and discovery columns are created now, unused, so #122 and #123 need no migration of `hosts`.

A profile with problems allows nothing until they are fixed: its settings are never replaced by `host_defaults`, which can be looser. Nothing in #72 enforces a setting yet, so #73 and the later features follow the rule in §7.35.2.

Hosts, labels and join tokens: admins register agentless hosts with `tidepool hosts add` (not `register`, which the CLI's checks find too close to `deregister`) and change them with `hosts edit`; a pasted host key is pinned with the source `pasted`. An `enroll_hosts` entry's scope is exact: a token's labels must hold every key the entry names and no other, an enroller edits only the keys their entry names on a host it covers, and non-admins see the hosts their `host_logins`, `approve_access` or `enroll_hosts` entries match. `os`, `arch` and `hostname` are reserved for the agent, and a host has at most 64 labels. A join token can name a host to enroll it again, which keeps its profile and labels, and an admin can put a new host's name in one. Enrollers act with `vm_control` tokens, since developers can't hold `admin` ones. Deregistration in #72 marks the host, revokes its join tokens and certificates, audits it and frees its name; ending sessions, revoking grants and the agent's clean-up come with #76.

Join tokens are capped at 100 usable ones a user and admins can list them (`GET /api/admin/host-join-tokens`, `tidepool hosts tokens`). An admin's `read` or `vm_control` token acts on hosts with the admin's own permission sets, and a token limited to servers reaches no hosts. Registration refuses addresses that name the control server itself or its link, and host keys that aren't plainly the host's; the check of the address a name resolves to when the gateway dials comes with #73. Access rules may match `os`, `arch` and `hostname`, as the PRD said; the PRD, the API and the user docs now warn that the machine itself reports them.

§7.35.1, §7.35.2, §7.35.8, §7.35.11, §7.26.3, §7.26.4, §7.23, §10.1 and §13.13 are updated.

## Why

The lead approved the design, including the exact enroll scope, host visibility, re-enroll tokens, the reserved agent labels and the minimal deregistration. Storing profile ids in permission sets was the lead's call: a rename must not change scope. Leaving the later features' spec keys out keeps a spec from holding settings nothing applies yet.
