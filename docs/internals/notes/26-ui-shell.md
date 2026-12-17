# #26 add UI layout, theme and asset pipeline

## What the PRD said

§14.1 drew the top bar with Activity, Servers, Sessions and Admin, and said the links collapse into a menu on phones. §12 took Logpond's theme modes without saying where the choice is kept. §11 took Logpond's stack (HTMX, Alpine.js, embedded files) without saying how the vendored files are pinned or what Content-Security-Policy the UI sends.

## What was done

The top bar has Activity, Servers, Sessions, Hosts, Access and Admin, "+ New server", the theme switch and the account menu, as drawn in the chosen main screens (`docs/internals/ui-layout.md`). At 900px and narrower the links, Account and an Auto, Light and Dark switch move into a menu that slides in from the right below the bar, as in the chosen mobile layouts. The theme is kept in a `tidepool_theme` cookie that the server reads to render `<html data-theme>`. The UI uses Alpine's CSP build and HTMX with `allowEval` off, so every UI response carries a policy without `'unsafe-eval'` or `'unsafe-inline'`, plus `X-Frame-Options`, `Referrer-Policy` and `X-Content-Type-Options`. Vendored files are committed and pinned through `internal/ui/package-lock.json`, `scripts/uideps.sh --check` runs in CI, and static files are served at content-hashed URLs with a one-year cache, gzipped once at startup for browsers that accept it so the §11 page budget holds over the wire. The terminal and replay pages will set their own policy; the replay page needs `'wasm-unsafe-eval'` for asciinema-player. §11, §12 and §14.1 are updated.

## Why

The canvases the user chose show Hosts and Access in the top bar, and the PRD's §7.24 has views for both. A cookie lets the server render the right theme on the first paint without an inline script, which the policy forbids; localStorage would need one or flash the wrong theme. The #94 security review asked for the headers on every UI response; the CSP build keeps the policy strict. Committing the vendored files keeps `go build` and the release build working without the network, and the lockfile pins let Dependabot propose bumps.
