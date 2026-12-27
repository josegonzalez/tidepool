# #77 Hosts list and host page

## What the PRD said

§14.7 sketched the hosts list with label filters, a Request button in the rows, and marks for relays and discovery sources. It named "Register host" and "Enroll host" and said what the first asks for. It described no page for a single host, no search, and not where an admin decides on a host's keys or confirms `gateway_only`.

## What was done

`/hosts` is one table with a search over names and labels, labels picked from the rows and a health filter. `/hosts/{id}` is a page per host, `/hosts/{id}/edit` changes its labels and settings, `/hosts/register` and `/hosts/enroll` add one. They act through `hosts.Service` as the caller the API would see (`hostsapi.Caller`), so a page can't allow what the API refuses. §14.7 describes them now.

An admin decides on a host's SSH keys on its page as well as under "Needs attention". Both use the same parts, and send the fingerprints that were shown, so keys that changed meanwhile are never accepted or dismissed. The API and the CLI dismiss without naming keys, as before. Accepting the keys of a host that is confirmed already is only that, so it can't confirm one that was enrolled again meanwhile. Confirming `gateway_only` works the same way.

The edit forms send what the page showed beside what was filled in, and only the difference is saved. Two people editing different labels at once both keep their change.

The `ssh` commands name the host by its id where its name could reach something else: when a user other than an admin picked the name, and where `<login>+<name>` is a server of theirs, which their username or server login before the name makes it, whichever account it was meant for. For someone who may use any account the command has `LOGIN`, which no account can be called.

What a host's agent and the gateway report as errors is shown to admins only, as in the API, on one line, without invisible characters, and in quotes.

A join token is shown once and a page sent again makes no other. The CA certificate and the command beside it aren't secret and stay on the page when it is left.

Deregistering is a page of its own, `/hosts/{id}/deregister`. The page has no single "force": that the gateway is the only way in, and that the machine is registered twice, are refused and confirmed one at a time, so whoever confirms the first still learns of the second. `hosts.DeregisterOptions` has `Closed` for it. The second confirmation carries a code for the hosts that were named, so one registered meanwhile is asked about again. The code is an HMAC with a key made from the session secret, as preview cookies have, since a plain hash would let an enroller check a guess at a host they can't see. The API and the CLI keep `force` for both.

Not there yet:

- A token to enroll a host again, the list of join tokens, and pasting another key for a host that is registered are in the CLI and the API only.
- Relays, stored credentials and discovery sources have no marks, since the features don't exist yet.
- The pages don't reload by themselves.

## Why

The user picked one table and a page per host from three drawn variants, wanted Connect to open the web terminal with the `ssh` command beside it, and wanted key decisions in both places.
