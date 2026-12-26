# Development

This page is for people working on Tidepool itself. The specification is the [product requirements document](internals/PRD.md), the order work happens in is the [implementation plan](internals/IMPLEMENTATION-PLAN.md), and the rules for changes (tests, coverage, the PRD, commits and pull requests) are in [`AGENTS.md`](../AGENTS.md).

## Setup

The project uses [mise](https://mise.jdx.dev/) to pin its tools (Go, golangci-lint, shellcheck, bats, Node.js for the browser tests, GoReleaser and cosign) and to run tasks. `mise.lock` records each tool's download URL and checksum for Linux and macOS on x64 and arm64, and `mise install` checks downloads against it. It needs mise 2026.11.0 or later.

```shell
git clone https://github.com/josegonzalez/tidepool.git
cd tidepool
mise install
```

To change a tool's version, edit `mise.toml`, run `mise lock --platform linux-arm64,linux-x64,macos-arm64,macos-x64`, and commit `mise.lock` with it.

## Tasks

| Command | What it does |
| --- | --- |
| `mise run build` | Builds `bin/tidepool` (static, `CGO_ENABLED=0`), with `git describe` as its version. |
| `mise run test` | Runs every unit test with the race detector. |
| `mise run test:quick [packages...]` | Runs the unit tests of the packages given (default `./...`), for example `mise run test:quick ./internal/clock/...`. |
| `mise run test:root` | Runs every unit test as root in the `golang` image of mise's Go version, through the local Docker, with the module and build caches in Docker volumes. Root can write to read-only folders, so a test that makes a failure with permissions must make it another way, such as a file where a folder goes, or skip that case when `os.Geteuid() == 0`. CI runs only the kill helper's tests as root, in the `test` job. |
| `mise run coverage` | Runs every unit test with the race detector and a coverage profile, and fails below 95% in total (see [the coverage gate](#the-coverage-gate)). |
| `mise run lint` | Runs golangci-lint (`lint:go`), shellcheck (`lint:shell`) on `scripts/`, `test/bats/` and `test/image/`, and `tofu fmt -check` and `tofu validate` (`lint:tofu`) on the example modules in `examples/providers/`, which downloads their providers from the OpenTofu registry. |
| `mise run generate` | Regenerates generated code (`go generate ./...`), such as the API models (see [the HTTP API](#the-http-api)). Run it after changing a generator's input, and commit the result. |
| `mise run test:bats` | Runs the shell script tests in `test/bats/`. |
| `mise run integration` | Runs the integration tests in `test/integration/` (build tag `integration`). The gateway's test needs the OpenSSH client, `sshd` and `sftp-server`, and `mosh` for its mosh step; it skips without them, but fails in CI (`CI` set). |
| `mise run test:docker` | Runs the Docker example provider (`examples/providers/docker`) against the local Docker: the conformance suite, both storage modes and snapshots (`test/dockerprovider/`, build tag `dockere2e`). |
| `mise run test:tofu-docker` | Runs the OpenTofu Docker example module (`examples/providers/opentofu-docker`) through the OpenTofu runner and its encrypted state backend against the local Docker: the conformance suite, stop and start keeping the container, and the operator's limits (`test/tofudocker/`, build tag `tofudockere2e`). Needs `tofu` (`mise install opentofu`). |
| `mise run e2e` | Runs the end-to-end suite against the local Docker (`test/e2e/`, build tag `e2e`): it builds the server and a Linux agent, builds a server image with the agent and sshd, starts `tidepool server` with the Docker example provider, creates a server whose agent joins and bootstraps, runs a command on it through the gateway with the OpenSSH client, reads the session's recording, shares it with a second user who logs in to an account of their own and loses it when it is unshared, stops and starts the server, connects again with `tidepool connect` and terminates it. Beside them it runs the agent's `TestEndConnectionsWithSSHD`, which changes accounts and starts an sshd, in containers of that image, with Docker's default capabilities and with `SYS_PTRACE`. Needs `docker` and `ssh`. On Linux the agents reach the server at the default bridge's gateway; elsewhere (Docker Desktop, OrbStack) at `host.docker.internal`; `TIDEPOOL_E2E_AGENT_HOST` and `TIDEPOOL_E2E_AGENT_BIND` override them. |
| `mise run test:ui` | Runs the browser tests in `test/ui/` with Playwright and Chromium against a freshly built server (see [the web UI](#the-web-ui)). |
| `mise run ui:vendor` | Vendors the UI's frontend files at the versions pinned in `internal/ui/package-lock.json` (`scripts/uideps.sh`). |
| `mise run ui:vendor:check` | Fails unless the vendored UI files match those pins. |
| `mise run docs` | Builds the documentation site. A placeholder until #84 adds it. |
| `mise run vulncheck` | Checks the Go version and modules against the Go vulnerability database with govulncheck, pinned by the `tool` directive in `go.mod`. |
| `mise run release:check` | Validates `.goreleaser.yaml`. |
| `mise run test:image` | Checks the images the last `release:snapshot` loaded into Docker. |
| `mise run release:snapshot` | Builds every release binary and archive into `dist/` and the image for both platforms into the local Docker, without publishing or signing (see [releasing](#releasing)). |

## Test tiers

- **Quick**, while working: `mise run test:quick` with the packages you touched.
- **Full**, before opening a pull request and after a rebase that touched shared code: `mise run lint`, `mise run test` and `mise run coverage`, plus `mise run test:bats` when shell scripts changed.
- **Integration and UI**, when a change touches what they cover: `mise run integration`, and `mise run test:ui` for anything in `internal/ui/`, `test/ui/` or what the pages show.
- **Docker provider**, for changes to `examples/providers/docker/` or what it relies on: `mise run test:bats` and `mise run test:docker`.
- **End to end**, for changes to how a server is created, bootstrapped, reached through the gateway, recorded, stopped or started: `mise run e2e`.
- **OpenTofu Docker module**, for changes to `examples/providers/opentofu-docker/`, `internal/providers/tofu/` or what they rely on: `mise run lint:tofu` and `mise run test:tofu-docker`.

Tests use the standard library's `testing` package only, with no assertion or mocking libraries; prefer real in-memory or temp-dir implementations to mocks. A test starts with `t.Parallel()` unless it changes something the whole process shares, such as a package variable or an environment variable with `t.Setenv`.

A test that writes a script or a program and then runs it writes it with `exectest.Write` from `internal/exectest`, not `os.WriteFile`. Linux doesn't run a file that is open for writing, and a process a parallel test starts while the file is open holds it open a little longer, so the run sometimes failed with "text file busy". The helper keeps processes from starting while the file is open. `TestProgramsAreWrittenSafely` in that package reads every test and fails for one that writes an executable file any other way, or with a mode that isn't a number. For a file that nothing runs, say why on the line above it: `//exectest:never-run <reason>`.

A parallel test that makes requests to an `httptest` server makes them with that server's own client, `srv.Client()` (`HTTP()` on `objstoretest.Fake`), not `http.DefaultClient`. Closing any `httptest` server also closes the idle connections of the default transport, which sometimes fails another test's request with "CloseIdleConnections called".

Tests that load the PKI with `pki.Load` give it `pkitest.Keys(t)` from `internal/pki/pkitest` as the source: a keys folder already holding an OIDC signing key that every test shares, and an SSH CA key and a gateway host key of the folder's own. The helper writes them without the syncs to disk that `keys.Dir.Create` does for each key, which were most of `pki.Load`'s time in a test. The OIDC keys are RSA keys kept in `internal/pki/pkitest/testdata/oidc.pem` for the tests alone, since making one is slow. `pki.Load` still makes the TLS CA, dated by the test's clock. A test that starts from a folder without one of those keys removes its file.

The unit tests (`mise run test`, `mise run test:quick` and `scripts/coverage.sh`) run with the race detector everywhere except in the SQLite engine: `-gcflags='modernc.org/sqlite/lib=-race=false'` builds `modernc.org/sqlite/lib`, SQLite's C translated to Go, without the detector's instrumentation. Instrumenting every memory access of the engine made it most of the tests' CPU time, and a race inside SQLite's own memory is not ours to find. Every other package, ours, the rest of the driver and `database/sql`, keeps the instrumentation, so a race in how we call the store is still reported.

Never widen the pattern, for example to `modernc.org/sqlite/...`. The linker keeps one copy of the code the compiler generates for a generic type or a struct comparison, whichever package it came from, so a package built without the instrumentation can take it away from every other package that uses the same code. `modernc.org/sqlite` itself holds the generic map behind `sync.Map`: built without the instrumentation, every `sync.Map` in the test binary lost it, and the tests of `commands` reported false data races in `encoding/json`'s cache in four runs out of five. `modernc.org/sqlite/lib` holds no generic code, only struct comparison functions, so the one gap left is that a `==` on a struct with the same memory layout elsewhere may miss a racy read; it never reports a false race.

`mise run test:bats` runs the test files side by side when GNU `parallel` is installed, as it is on CI's runners, and the tests of one file in turn, since starting each through `parallel` takes longer than most tests do. Each test works in its own `BATS_TEST_TMPDIR`.

Code that reads the time or waits on timers takes an `internal/clock.Clock`. Production code uses `clock.New()`, and tests use `clock.NewFake(start)`, move time with `Advance` or `Set`, and use `BlockUntil` to know the code under test has started waiting. Tests never sleep to wait for a timer. A goroutine woken by a timer runs beside the `Advance` that woke it, so the wait it starts next may or may not end in the same `Advance` when that moves the clock further than the first wait: a test that counts a loop's waits, or that moves past several deadlines of a goroutine whose order matters (a job's lease renewal and its queue's next look, say), advances by one wait at a time with `BlockUntil` in between.

## The coverage gate

`scripts/coverage.sh` (run by `mise run coverage`) runs `go test -race` (with the SQLite engine left out of the race detector, as above) with a coverage profile, prints the coverage of each package and the total, and fails when the total is below `COVERAGE_THRESHOLD` percent, 95.0 by default. CI runs it at 95.0. It runs the test binaries of more packages at once than there are cores, half as many again, since each binary built with the race detector waits a second before it exits. Packages without tests count as 0%. Only `cmd/tidepool/main.go` and generated files (those with the standard `// Code generated ... DO NOT EDIT.` line) are left out of the total. The filtered profile is written to `coverage.out` (or `COVERAGE_PROFILE`), so `go tool cover -html=coverage.out` shows what is not covered.

New code comes with tests that keep its package, and the total, at or above the gate. Keep `cmd/tidepool/main.go` trivial: command wiring lives in `commands.Commands`, which is tested.

## The database

`internal/store` opens the SQLite database (`/data/tidepool.db` by default) with the pure-Go `modernc.org/sqlite` driver, in WAL mode with foreign keys on. A `Store` has two pools on the file: the writer (`DB`, and `Tx` for transactions) has one connection, so writes in the process queue for it instead of failing with `SQLITE_BUSY`, and the readers (`ReadDB`, and `ReadTx` for a consistent snapshot) are a small read-only pool that WAL lets run beside the writer. Times are stored in UTC in SQLite's text format.

Each connection of both pools keeps up to 128 prepared statements, by their SQL (`internal/store/stmtcache.go`): the driver otherwise parses and plans a statement again on every `Exec` and `Query`. Callers use `*sql.DB` and `*sql.Tx` as usual and don't need `Prepare`. Only single `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `WITH` and `REPLACE` statements are kept, not scripts, `PRAGMA`s or schema changes. SQLite prepares a kept statement again by itself after a schema change, and a statement that fails is dropped and prepared again on its next use. Prefer SQL with `?` placeholders over SQL built with values in it, so the same text is reused.

Inside a `Tx` or `ReadTx` callback, use the `*sql.Tx` it passes for every statement. Calling `DB`, or starting another `Tx`, inside a `Tx` waits forever for the connection the transaction holds, and `ReadDB` inside a `Tx` doesn't see the transaction's uncommitted writes. Calling `ReadDB`, or starting another `ReadTx`, inside a `ReadTx` takes a second connection from the pool of four, so enough of them at once wait for each other forever.

Tests that need a database call `storetest.New(t)` from `internal/store/storetest`, which opens a new file in the test's temporary directory with every migration applied and closes it when the test ends. The file is a copy of a database migrated once per test binary, since applying every migration to each test's file is slow under the race detector. `scripts/coverage.sh` names a folder, new for each run, in `TIDEPOOL_STORETEST_TEMPLATES`, and the run's test binaries share one migrated database there. Don't set it to a folder you keep: its database would miss later migrations. It opens with `synchronous(OFF)` instead of the server's `FULL`, through `internal/store/internal/storeseam`, which only packages under `internal/store` can import: the file is thrown away when the test ends, and syncing every commit to disk made the store's tests on CI about 40% slower. No product code can reach that setting, and `internal/store`'s own tests still check the default.

A test that must open the file itself, because it starts the server on a data directory or closes the store, calls `storetest.Seed(t, path)` first: it writes a copy of the same migrated database to `path`, so `store.Open` finds nothing to migrate. The `commands` tests that start a server do this for `<data_dir>/tidepool.db`; applying every migration on each server's first start was close to half of their CPU time.

### Adding a migration

The whole schema lives in one directory, `internal/store/migrations/`, embedded in the binary. A package that needs a table or a schema change adds a file there; packages don't register migrations of their own, so the schema has one order and a migration can use any table an earlier one made.

1. Name the file `NNNN_name.sql`, with the next unused four-digit version and a lowercase, underscore-separated name, such as `0007_audit_events.sql`. Versions start at `0001`, and two files can't share one.
2. Write plain SQLite statements, as many as the change needs, including triggers. The file runs in one transaction with foreign key enforcement off, and commits only if `PRAGMA foreign_key_check` then finds no violation that wasn't there before it ran (an older orphan row doesn't block it), so a table rebuild (create the new table, copy the rows, drop the old one, rename) is safe.
3. Run the tests: every `store.Open` applies it, and so does the database `storetest.New` copies.

`store.Open` applies the migrations the database doesn't have yet, in version order, and records each in `schema_migrations`, so restarting applies nothing new. It refuses to start, with an error that says what to do, when the database has a migration newer than any the binary knows (it was used by a newer release), or when the recorded migrations don't match the binary's. So once a migration is on `main`, never edit, rename or delete it: change the schema with a new one. When two pull requests pick the same number, the second one's tests fail after it rebases (two files with one version), and it renumbers its file.

## Background jobs

`internal/jobs` is the durable job queue: work such as provisioning, cleanup, archive and indexing lives in the `jobs` table, so it survives a restart. Its package doc describes the states, retries, leases and shutdown in full.

To add a job kind:

1. Pick a kind name, such as `vm.provision`, and a payload type that marshals to JSON. The payload holds ids, never secrets or the data they refer to: it is stored in the clear, and capped at 64 KiB. The handler looks up what it needs, secrets included, when it runs.
2. Register a handler on the server's `*jobs.Queue` before `Run` starts: `q.Register("vm.provision", handler, opts...)`. The handler gets the job (decode its payload with `job.Decode(&p)`) and returns nil when done, an error to retry with backoff, or `jobs.Permanent(err)` to fail at once. It must return soon after its context is cancelled, and it can run more than once for one job (a retry, or a crash mid-attempt), so make it safe to repeat. `jobs.AttemptTimeout(d)` changes how long an attempt may run (30 minutes by default), and `jobs.Concurrency(n)` caps how many of the kind run at once.
3. Enqueue with `q.Enqueue(ctx, kind, payload, opts...)`, or `q.EnqueueTx` inside the write transaction that creates the rows the job works on. Options set a later run time (`jobs.RunAt`), a dedupe key (`jobs.DedupeKey`), the server (`jobs.ForVM`) and the attempt limit (`jobs.MaxAttempts`, or `jobs.RetryForever` for cleanup). Build dedupe keys from server-side ids scoped to their owner, such as a recording id, never from user input alone; `Enqueue` reports whether it returned an existing job instead of adding one.
4. Remember that the error a job stores is shown to users, in the UI, the API and notices, so it must not contain secrets. Only errors wrapped with `jobs.Safe(err)` are stored (cut to 4 KiB); any other error is stored as a generic message and logged in full, and a panic is stored as "handler panicked".
5. Test the handler on its own, and the flow through a queue made with `jobs.New(storetest.New(t), jobs.Options{Clock: fake})`, moving time with the fake clock rather than sleeping.

## Running the server

`tidepool server` runs the control server. It reads the configuration file named by `--config` or `TIDEPOOL_CONFIG` (`/data/tidepool.yml` when neither is set, which may be missing) and the `TIDEPOOL_*` variables, creates `storage.data_dir` if needed, opens the database there, and serves the UI and API on `server.http_listen`, the Prometheus metrics on `server.metrics_listen`, the agent endpoints on `server.agent_listen` (port 8443, over TLS it ends itself with the TLS CA it keeps in `<data_dir>/keys`), and the SSH gateway on `server.ssh_listen` (port 22 by default, so set another port when not running as root). It logs JSON to stdout. To run it from a checkout without `/data`:

```shell
mise run build
TIDEPOOL_STORAGE_DATA_DIR=./tmp/data TIDEPOOL_SERVER_SSH_LISTEN=:2222 bin/tidepool server
curl http://localhost:8080/healthz
curl http://127.0.0.1:9464/metrics
```

The server serves the agent binaries agents download and upgrade to (PRD §7.6.4) from `/usr/local/lib/tidepool/agent/linux/<arch>/tidepool`, where the image puts them. Outside the image, point `TIDEPOOL_AGENT_BINARIES_DIR` at a folder of the same layout, for example one holding `GOOS=linux` builds of your checkout; on Linux the server also serves its own executable for its architecture.

It also runs the job queue (`internal/jobs`) on the same database; register job kinds on it before it runs. The first SIGINT or SIGTERM stops it: it stops accepting connections and claiming jobs, waits up to `commands.ShutdownTimeout` (8 seconds) for requests in flight while the queue drains its handlers (`commands.JobsShutdownTimeout`, 4 seconds before they are cancelled and 4 more), closes the database and exits 0. Routes added with `server.Options.Mount` get a 60-second request context; event streams and WebSockets go in `Options.MountStreams`, which has none. The agent listener's routes go in `Options.MountAgent`, each with a `JoinToken` or `Agent` rule in `auth.DefaultRules`. SIGHUP reloads the configuration and logs which keys applied and which need a restart (PRD §7.25.2).

## The HTTP API

`api/openapi.yaml` is the API's contract (PRD §13), embedded in the binary as `api.Spec`. Go models are generated from it with [oapi-codegen](https://github.com/oapi-codegen/oapi-codegen) (models only, configured in `api/oapi-codegen.yaml`, pinned by the `tool` directive in `go.mod`) into `internal/api/gen/models.gen.go`. After changing the spec, run `mise run generate` and commit the result; CI fails when the generated code is out of date. Handlers are written by hand in `internal/server`, and use the generated types for their bodies.

API tests send their requests through `internal/api/apitest`: `apitest.New(t)` returns a validator whose `Serve` (an `http.Handler`) and `Send` (a running server) fail the test unless the spec documents the path, method and status and the response's headers and body match it. `CheckSchema` checks a body against a named schema, for responses to paths the spec can't list, such as the 404 for a path that doesn't exist.

## Signing in and authenticating API calls

`internal/auth` holds users, sessions, sign-in, API tokens, groups and permission sets (PRD §7.26). Every route has an access rule in `auth.DefaultRules`, keyed by method and route pattern (`"GET /api/me/tokens"`): open (`Public`), any signed-in user, `Admin`, `Session` (no API tokens), the token `Scope` it needs (by default `read` for `GET` and `HEAD`, `admin` otherwise), or a `Permission` flag from `internal/permissions`. A route without a rule is refused for everyone with `403`, and `TestEveryRouteHasARule` in `commands/` walks the real router so a new route can't ship without one, nor a rule outlive its route. A request without a user gets `401` (JSON) or, for a page, a redirect to `/login`.

To try the API from a checkout, start the server with a bootstrap admin, sign in with curl and keep the cookie, then choose a new password, which the first session must do before anything else:

```shell
TIDEPOOL_STORAGE_DATA_DIR=./tmp/data TIDEPOOL_SERVER_SSH_LISTEN=:2222 TIDEPOOL_AUTH_BOOTSTRAP_ADMIN='admin:a temporary password' bin/tidepool server
curl -c tmp/cookies -H 'Content-Type: application/json' -d '{"username":"admin","password":"a temporary password"}' http://localhost:8080/api/session
curl -b tmp/cookies -c tmp/cookies -H 'Content-Type: application/json' -d '{"new_password":"my own password"}' http://localhost:8080/api/me/password
curl -b tmp/cookies http://localhost:8080/api/me
```

With a bare name (`TIDEPOOL_AUTH_BOOTSTRAP_ADMIN=admin`) the temporary password is in the server's log, on the line `auth: bootstrap admin ready with a temporary password`. The session cookie is `tidepool_session` over plain HTTP and `__Host-tidepool_session` over HTTPS (`auth.session.secure_cookie`). JSON bodies must be sent as `application/json` (`415` otherwise) and are limited to 16 KiB. State-changing requests from another origin are refused with `403 cross_origin` (the browser's `Sec-Fetch-Site` and `Origin` headers); curl sends neither and is allowed. With a browser, `bin/tidepool login --server http://localhost:8080` signs the CLI in and saves a token for it (`--scope admin` for the admin commands). Without one, an admin session can make an API token for the CLI (the value is shown once), and the API commands read it from a file:

```shell
curl -b tmp/cookies -H 'Content-Type: application/json' -d '{"name":"cli","scope":"admin","expires_in_days":30}' http://localhost:8080/api/me/tokens
printf '%s' 'tp_...' > tmp/token && chmod 600 tmp/token
TIDEPOOL_SERVER=http://localhost:8080 TIDEPOOL_TOKEN_FILE=tmp/token bin/tidepool groups list
```

In code, `auth.FromContext(ctx)` returns the signed-in `*auth.Principal`; the middleware also sets the audit actor. Give a new route its rule in `auth.DefaultRules`; `auth.RequireAdmin` and `auth.RequireSession` remain for handlers that check again. `Service.Permissions(ctx, userID)` returns a user's effective permissions (the union of the sets assigned to them and their groups), and `Principal.ScopeAllows` and `Principal.AllowsServer` say what an API token may do. Every route mounted with `server.Options.MountStreams` goes through `auth.Service.TrackStreams`, which ends the stream when its session, token or user loses access (sign-out, password change, disable, role change, eviction, the session's or token's expiry, a revoked token, a change to the user's groups or permission sets). Running behind a reverse proxy without `auth.proxy.trusted_proxies` makes every client share the proxy's address, and so one sign-in rate limit; the server logs a warning about it at most once an hour. Tests sign in for real: see `internal/auth/helpers_test.go` and `internal/auth/authapi/authapi_test.go`, which use small argon2 parameters (`auth.HashParams`) so hashing stays fast. The browser tests sign in once as the bootstrap admin in `test/ui/e2e/auth.setup.mjs` and reuse the session; a spec that needs to start signed out sets `test.use({ storageState: { cookies: [], origins: [] } })`.

## The web UI

`internal/ui` serves the web UI (PRD §7.24, §11, §12): server-rendered `html/template` pages with HTMX and Alpine.js, in the Tide look, embedded in the binary. `tidepool server` mounts it with `server.Options.Mount`, beside the API and `/healthz`. The chosen designs are in [`docs/internals/ui-layout.md`](internals/ui-layout.md).

- **Templates.** `templates/layout.html` is the page shell: the top bar (PRD §14.1), the slide-in menu that replaces its links at 900px and narrower (`width <= 900px`), and the theme switch. Each file in `templates/pages/` is a page that defines `content`, and `head`, where it links the stylesheets and scripts it needs beside the ones every page has (the terminal and player pages load xterm.js and asciinema-player there). Pages render with `pageData`; `UI.renderPage` fills in the theme and the account menu. Every page is rendered once at startup, so a broken template stops the server instead of a request.
- **Styles and scripts.** `static/css/*.css` and `static/js/*.js` are joined in name order into one minified bundle each (`css/app.css`, `js/app.js`), which every page loads. Only what the page shell or the home page uses goes there. Everything else goes in `static/pages/`, whose files are minified and served one by one, and which each page links in its `head`: `panel.css` and `panel.js` (cards, form rows and tables, and the forms htmx sends), `auth.css`, `account.css`, `templates.*`, `admin.*`, `servers.*`, `server.js` and `sessions.css`. Add a file per feature there rather than growing a shared one. The jobs, terminal and player pages' own files are in `static/jobs/`, `static/terminal/` and `static/player/`, and work the same way.
- **Linking a page's files.** A page links its stylesheets first, in the order of `sheetOrder` in `internal/ui/pageassets_test.go`, since a later one's rules win, then its scripts, which run after `app.js` and before Alpine. `TestPagesLinkTheStylesAndScriptsTheyNeed` fails when a rule of a stylesheet the page doesn't link can match it, when it has an Alpine component or attribute that a script it doesn't link handles, and when it links a stylesheet it doesn't use; every page the package's tests render is checked for missing files too. A new stylesheet goes in `sheetOrder`, and a new script in `scriptOrder` and, unless it defines an Alpine component the page uses, in `scriptMarkers` with the attribute that needs it. An htmx swap replaces only part of a page and loads no files, so what it brings must use only what the page already links.
- **Tokens.** Colors, fonts, spacing and radii come from the tokens in `static/css/00-base.css`, written `light-dark(<light>, <dark>)`; feature files never use raw colors or font stacks. The server refuses to start when one of Tidepool's stylesheets or a template reads a custom property nothing defines (comments don't count; `var(--name, <fallback>)` opts out), and `contrast_test.go` checks the text and background tokens against WCAG AA in both themes.
- **Static URLs.** Every file under `static/` is served at `/static/<path>` and at a hashed URL with the first 12 hex digits of its SHA-256 before the extension (`/static/vendor/htmx.min.3f2a1b9c0d4e.js`). Templates link files with `{{asset "vendor/htmx.min.js"}}`, which returns the hashed URL; hashed URLs are cached for a year (`immutable`), plain ones revalidate with their ETag. Font URLs in the stylesheets are rewritten to their hashed URLs. Text files (the bundles, vendored scripts and stylesheets) are gzipped once at startup and served gzipped, with their own ETag and `Vary: Accept-Encoding`, to browsers that accept it.
- **Theme.** Auto, Light and Dark are kept in the `tidepool_theme` cookie, which the server reads to render `<html data-theme>`; Auto leaves the attribute off and follows the system.
- **Security headers.** Every UI route is behind `ui.SecurityHeaders`: a Content-Security-Policy that allows scripts, styles, fonts and connections from the server only, with no `'unsafe-inline'` or `'unsafe-eval'` and `frame-ancestors 'none'`, plus `X-Frame-Options: DENY`, `Referrer-Policy: same-origin` and `X-Content-Type-Options: nosniff`. So templates have no `style` attributes, inline `<script>` or `<style>`, or `on*` handlers (a test checks), and Alpine is its CSP build: expressions in templates stay to property reads, method calls, comparisons and simple assignments, and anything else goes in an `Alpine.data` component in a script. HTMX runs with `allowEval` off, so no `hx-on` or trigger filters, and with `attributesToSettle` set to `class`, `width` and `height`: by default a swap also copies a `style` attribute that a script left on the element it replaces (Alpine's `x-show`, a browser extension) onto the new one, an inline style the policy blocks. A handler that needs a different policy sets the header itself before writing: the session player sets `ui.PlayerContentSecurityPolicy`, which adds `'wasm-unsafe-eval'` for asciinema-player and the inline styles it sets, and the terminal page sets `ui.TerminalContentSecurityPolicy`, which adds only the inline styles xterm.js sets (its `<style>` elements for the theme and row sizes).
- **Budget.** The home page and what it links stay under 60KB as served to a browser that accepts gzip (`TestHomePageBudget`), so what only other pages need stays out of the bundles, and the terminal and player files load only on their pages. `go test ./internal/ui -run TestHomePageBudget -v` prints what each file adds.

### Vendored files

`internal/ui/static/vendor/` holds HTMX and its SSE and WebSocket extensions, Alpine.js's CSP build, xterm.js and its fit add-on, asciinema-player and the IBM Plex Mono fonts, with their licenses, and is committed. Their versions are pinned exactly in `internal/ui/package.json` and `internal/ui/package-lock.json`, which exist only as the record of those versions; nothing is installed from npm. `scripts/uideps.sh` (`mise run ui:vendor`) downloads each package's tarball from the lockfile's URL, checks its sha512 integrity, extracts the files the UI serves, and writes `VERSIONS` and `SHA256SUMS`. Verified tarballs are cached in `.vendor-cache/`. To bump a dependency, change its pin in `package.json`, run `npm install --package-lock-only --ignore-scripts --prefix internal/ui` and `mise run ui:vendor`, and commit the three. `mise run ui:vendor:check` (in CI's `ui` job) fails when the committed files don't match the pins, and a unit test checks the embedded files against `SHA256SUMS`. To add a package, add its pin and a file mapping in `scripts/uideps.sh`.

### Browser tests

`test/ui/` is a Playwright suite in JavaScript, run by `mise run test:ui`. It builds `tmp/ui-test/tidepool`, starts `tidepool server` with an empty configuration, a bootstrap admin and a temporary data directory on a free port in 8200-8299, and runs `e2e/*.spec.mjs` in Chromium's headless shell, signed in as the admin (see [signing in](#signing-in-and-authenticating-api-calls)). Every test fails on a console error or page error in any page of its browser context, which is also how Content-Security-Policy violations show; a page from a context the test makes itself is checked too once passed to the `watch(page)` fixture, and a spec that expects an error, such as the browser's note about a page answered with 401, lists it in `expectedErrors`. `e2e/screenshots.spec.mjs` writes the home page in both themes at desktop and phone sizes, with the feed seeded with the entries of the PRD's sketch and read as their owner, so other specs' entries don't show, the open menu, the account pages in both themes at both sizes, and the sign-in page, to `test/ui/test-results/screenshots/`. Specs that change an account use the `join` fixture in `test/ui/join.mjs`, which joins as a new developer through an invite and closes the browser context after the test, so they never touch the admin's account. CI runs four tests at a time and retries a failed test once against the same server, recording a trace of the retry only (a local run keeps the trace of every failed test), so a test that makes something with a fixed name passes it through `attempt(name)` from `test/ui/fixtures.mjs`, which adds the retry and `--repeat-each` copy to the name. A test that saves a form htmx sends and then acts on the page again clicks through `swapPanel(page, button)`, which waits for the answer to replace the panel: a message such as "The provider is saved." can't tell one save from the next, and a click while a save is in flight is dropped. The server is built with the `uitest` tag, whose test-only routes publish activity entries, and whose `tidepool_test_viewer` cookie makes a signed-in request read the feed as the user it names, and whose gateway reaches every server at a tiny line shell in the process (`commands/uitest_shell.go`) instead of through an agent's tunnel, so the web terminal spec has a shell to type into; the account of a user a server is shared with is taken as made there, since no agent makes it. Run one spec with `cd test/ui && npx playwright test e2e/shell.spec.mjs`, or see failures with `npx playwright show-report`.

## Recording audit entries

`internal/audit` is the audit log (PRD §7.27). The server records every write request automatically: `audit.Recorder.Middleware` (wired with `auditapi.RecordWrites`) records each non-`GET` request that matched a route, and each one that failed, with the signed-in user that `auth`'s middleware sets with `audit.WithActor` (`anonymous` without one). A feature makes its entries useful this way:

1. Record a change in the same transaction as the change, with `rec.RecordTx(ctx, tx, audit.Entry{Action: "user.update", Target: audit.Target{Type: "user", ID: id, Name: name}, Before: before, After: after})`, and return its error from the transaction, so a change never commits without its entry. Name actions `<object>.<verb>`. `Before` and `After` are maps or structs, compared as the JSON they marshal to with the API's field names; the entry keeps the keys that changed plus `id` and `name`, and drops secret keys (passwords, tokens, hashes, keys and the like, in any case or camelCase) at any depth, so never rename a secret field to slip past that. Once a handler has called `RecordTx` or `Record`, the middleware adds no second entry for a successful request.
2. A handler that has no transaction names the request's entry with `audit.Annotate(ctx, action, target, details)` and `audit.SetChange`, marks a 2xx that didn't do its job with `audit.Fail`, and drops the entry of a write route that changed nothing with `audit.Skip`.
3. Automatic work (idle stops, pool recycling, cleanups) records with `rec.Record(ctx, audit.Entry{Actor: &audit.System, ...})`. Never call `Record` inside a `store.Tx` callback: it opens its own transaction. Failures (`Outcome: audit.OutcomeFailure`) go through a writer that merges repeats.
4. Test entries with a recorder on `storetest.New(t)` and a fake clock, reading them back with `rec.Search`, and call `rec.Flush()` before reading failures.

Entries are searched with `internal/query`, a port of Logpond's search language that compiles to parameterized SQL for a `query.Schema`; a feature that needs search over its own table can describe its columns in a schema and reuse it. The admin routes are in `internal/audit/auditapi`, behind an `Authorizer`, which `tidepool server` sets to `auth.AdminCheck`: search with `auditapi.Mount`, and export and purge, which can outlast the request timeout, with `auditapi.MountStreams`.

## Publishing events and activity

`internal/events` is the in-process publish/subscribe hub behind the event streams (PRD §13.11), and `internal/activity` is the activity feed on the home page and `GET /api/events` (PRD §7.24, §14.2). `tidepool server` makes one hub and one feed, and closes the hub when it shuts down, which ends every stream.

1. To add a line to the feed outside a transaction, record it with `feed.Record(ctx, activity.Entry{Kind: activity.KindLifecycle, Action: "vm.running", OwnerID: ownerID, ActorID: userID, ActorName: username, TargetType: "vm", TargetID: id, TargetName: name, Summary: "running  go-dev v7"})`. It is stored in `activity_events` and published at once. `Kind` is `lifecycle`, `session` or `job` (the feed's kind filter); `OwnerID` is the user whose server or job it is and `ActorID` who did it (empty for the system), which together decide who sees it; `Summary` is the text after the target's name. `Record` opens its own transaction, so never call it inside a `store.Tx` callback. A change made in a transaction uses `feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error { ...; return record(e) })`, which writes the entries in the transaction and publishes them only after it commits, so the feed never shows a change that rolled back.
2. The feed isn't the audit log: record the audit entry too (see below) when the change is a write. The feed is the short story users read; the audit log is the complete record admins search.
3. Other events, such as a server's state and progress log for `GET /api/vms/{id}/stream`, publish straight on the hub with `hub.Publish(type, data)`, where `type` becomes the SSE event name and `data` must not be changed afterwards. A stream handler calls `hub.Serve(w, r, events.StreamOptions{Filter: ..., Render: ...})` and is mounted with `server.Options.MountStreams`. Filters run inside `Publish` under the hub's lock, so keep them to field comparisons. The hub keeps one resume window of 1,024 events for every type, so a high-volume stream, such as VM progress logs, gets its own hub (`events.New`) rather than pushing the feed's events out of the window. Pass `StreamOptions.Key` (`activity.StreamKey`: the signed-in user, or the client address otherwise) so the per-key stream cap applies; streams also end after an hour, so the client reconnects and its access is checked again. `Serve` resumes after `Last-Event-ID` (or the `after` query parameter, which pages fill in with `hub.Cursor()` read before their data), writes a heartbeat comment every 25 seconds on the hub's clock, and sends a `reset` event when it can't replay what the client missed.
4. Test with `events.New(events.Options{Clock: fake})` and `activity.New(activity.Options{Store: storetest.New(t), Hub: hub, Clock: fake})`, reading `sub.C()` from `hub.Subscribe`, and move heartbeats and the hourly retention purge (`retention.activity`, 90 days by default) with the fake clock.

Who reads the feed comes from an `activity.ViewerFunc`. A zero `activity.Viewer` (nobody signed in) sees nothing, and a nil hook refuses every request. `tidepool server` passes `feedViewer`, which returns the signed-in user or `activity.ErrUnauthenticated`, for the home page, `/ui/activity`, `/ui/activity/stream` and `/api/events`, so the open-stream cap is per user (`activity.StreamKey`).

The browser tests publish entries through `POST /test/activity` and `POST /test/activity/seed`, and read the feed as a signed-in user named by the `tidepool_test_viewer` cookie (`commands/uitest.go`). These exist only in binaries built with `-tags uitest`, as `mise run test:ui` builds them; release builds never have them.

## Calling providers

`internal/providers` is the provider framework (PRD §7.3). `tidepool server` makes one `providers.Service` with a factory that makes each provider by its type, the script runner (`script.Factory`) or the OpenTofu runner (`tofu.Factory`); call a provider through it with `svc.Call(ctx, name, resource, providers.Request{Mode: providers.ModeCreate, ...})`. `resource` names what the call is about, such as `vm:<id>`: the Service hands the provider that resource's stored state blob and stores the one the response returns, so pass the same resource on every call for it, and `""` for `list`, `regions` and `sizes`. Read the result with `resp.Decode(&providers.CreateResult{})`. A mode the provider doesn't support answers an error that is `providers.ErrUnsupported`; any other failure is a `*providers.Error`, whose `Kind` says why, whose `Stderr` holds the script's diagnostics for the progress log, and which counts against the provider's health unless the caller cancelled it. Put template values in the request's fields, never in a command line.

A new provider type implements `providers.Provider` and passes `providertest.Run`, the conformance suite; a provider that makes real instances passes `providertest.RunWith` with a template and region it can use, as `test/dockerprovider` does for the Docker example. Code that calls providers tests against `providertest.Fake`, an in-memory provider whose `FailNext` makes calls fail. The script runner's tests use the test binary itself as the script (`internal/providers/script/helper_test.go`).

Providers come from the configuration file or the `providers` table. The Service resolves a name to the provider in effect on every call, so a database provider's script path is checked with `providers.ResolveScript` each time, and code never reads the table itself. Tests of database providers put an executable file in `providers.ScriptDir(dataDir)` of a temporary data directory, with a mode group and others can't write (every folder up to `/` too, so on Linux set `TMPDIR` to a folder in your home rather than `/tmp`, as CI does), and list the variables they set in `cfg.ProvidersAllowedEnv`; the UI browser tests write theirs into the test server's data directory (`test/ui/e2e/providers.spec.mjs`). A Service seals database providers' variables with `Options.EnvKey`, which `tidepool server` loads from `providers.EnvKeyPath(dataDir)`; tests leave it empty for a random key of their own. Calls on one resource take turns, and a call's state is saved even when its caller has gone, so a provider that finished its work isn't lost to a cancel. Scripts and OpenTofu run in `<data_dir>/provider-runs`. OpenTofu's provider plugins make their Unix sockets in a folder of each call's own in the temporary folder (`tofu.Options.SocketTemp`), not in the data directory; a test that makes sockets itself uses a short folder in `/tmp` (`shortDir`), since `t.TempDir` is too long for one on macOS.

The OpenTofu runner (`internal/providers/tofu`) copies a module into the call's directory and runs `tofu` there, with its state served from `provider_state` by `tofu.Backend` on a loopback port and per-run credentials. Its tests use the test binary as a fake `tofu` for failures and timing, and run the real `tofu` from `mise.toml` for the conformance suite, state encryption and module sources (`testdata/module`, which needs no network). Without `tofu` on `PATH` those tests skip, except in CI (`CI` set), where they fail; run them with `mise exec -- go test ./internal/providers/tofu/`, or install it with `mise install opentofu`.

## Layout

| Path | What it holds |
| --- | --- |
| `cmd/tidepool/` | The `main` package: it calls `command.Main` from [cli-skeleton](https://github.com/josegonzalez/cli-skeleton) with `commands.Commands`. `main_test.go` runs `commandtest.ValidateCommands`. |
| `commands/` | One file per CLI command, and `Commands`, which registers them by space-separated name (`"hosts list"`). |
| `internal/` | The server's packages, such as `internal/clock`. |
| `api/` | The OpenAPI document and the oapi-codegen configuration. |
| `internal/api/gen/` | Models generated from `api/openapi.yaml`. |
| `internal/server/` | The HTTP router, middleware, `/healthz`, metrics and the serve and shutdown lifecycle. |
| `internal/auth/` | Users, sessions, sign-in, invites, SSH keys, API tokens, groups, permission sets and the route rules, with their API in `authapi/` (see [signing in](#signing-in-and-authenticating-api-calls)). |
| `internal/permissions/` | The permission set document, its validation, and the union and checks over it. |
| `internal/templates/` | Templates and their versions, merged with the defaults block when read (`config.ResolveTemplate`), the declared templates' sync, and the API in `templatesapi/`. |
| `internal/homeseed/` | Home seeding's rules and writer (PRD §7.9.2.1): home file paths, modes and variables, archive checks, the seed stream and the confined writer the agent's `home-write` command runs as the user. |
| `internal/homefiles/` | A user's home files and archives, with their API in `homefilesapi/`. |
| `internal/providers/` | The provider framework: requests, responses, state blobs and health, with the script runner in `script/`, the OpenTofu runner and its state backend in `tofu/`, the conformance suite and an in-memory `Fake` in `providertest/`, and the admin API in `providersapi/`. |
| `internal/reconcile/` | Reconciliation (PRD §7.1.4): the periodic check that compares each provider's labelled instances with the servers, the needs attention list and its resolve actions, with the admin API in `reconcileapi/`. |
| `internal/quotas/` | Quotas (PRD §7.21): the limits in effect for a user, their use from the servers and the cost ledger, the checks on create and start, warnings, the `stop` sweep and the settings, with the API in `quotasapi/`. |
| `internal/runs/` | Non-interactive jobs (PRD §7.31): a job's server, the session that runs its command, its output, artifacts and retention, with the API in `runsapi/` and a test environment in `runstest/`. Not `internal/jobs`, the durable queue. |
| `internal/jobrun/` | The runner of a job's command on its server, `tidepool job-run`: it runs the command apart from its session, spools the output and signs the result. |
| `internal/audit/` | The audit log: recording, search, export, retention and purge, with its admin API in `auditapi/`. |
| `internal/events/` | The in-process publish/subscribe hub and its Server-Sent Events streams. |
| `internal/activity/` | The activity feed: recording, listing, filters and retention, with `GET /api/events` in `activityapi/`. |
| `internal/previews/` | HTTP previews of a server's ports (PRD §7.18): the previews of a server, the proxy that serves the preview domain through the agents' tunnels, and the API in `previewsapi/`. |
| `internal/recording/` | Sessions and their recordings (PRD §7.15): the gateway hook that records them as asciicast, startup recovery, and the API in `recordingapi/`. |
| `internal/query/` | The search language's parser and its compiler to SQL. |
| `internal/store/migrations/` | The database schema, as numbered SQL files (see [adding a migration](#adding-a-migration)). |
| `internal/ui/` | The web UI: templates, styles, scripts and vendored files (see [the web UI](#the-web-ui)). |
| `scripts/` | Shell scripts used by tasks and CI, each with bats tests in `test/bats/`. |
| `examples/providers/` | The example providers (PRD §7.3.3), such as the Docker script in `docker/` and the OpenTofu Docker module in `opentofu-docker/`, each with its README. |
| `test/integration/` | Integration tests that build and run the binary. |
| `test/ui/` | Browser tests (Playwright) that build and run the binary. |
| `test/bats/` | bats tests for `scripts/` and the example provider scripts. |
| `test/dockerprovider/` | The Docker example provider against a real Docker (build tag `dockere2e`, `mise run test:docker`). |
| `test/e2e/` | The end-to-end suite: the built server, the Docker example provider, a real agent and OpenSSH against a real Docker (build tag `e2e`, `mise run e2e`). Its server goes through `steps` in order, where later milestones add theirs, while the steps in `apart`, which make a server or containers of their own, run beside them. |
| `test/image/` | Checks of the images a snapshot build loads into Docker (`mise run test:image`). |
| `docs/` | Documentation, with design and process docs in `docs/internals/`. |

The version is set at build time with `-ldflags "-X main.Version=<version>"`. Without it, `internal/buildinfo` reports the module version Go recorded in the binary (from `go install` or a build in a git checkout), or `dev`.

## Continuous integration

The `ci` workflow runs on every push to `main` and every pull request; a new push to a pull request cancels its older run. Its `test` job checks that `mise.lock` matches `mise.toml` (`mise lock --check`), runs `mise run generate` and fails if that changes or adds files, then runs `mise run lint` and `mise run test:bats` side by side, and `mise run coverage` at 95.0. Its `docker-provider` job installs mosh and builds the packages layer of the end-to-end suite's image in the background while it sets up Go, runs `mise run integration` in a step of its own, since those tests are too short for a job of their own, then `mise run test:docker`, `mise run test:tofu-docker` and `mise run e2e` side by side against the runner's Docker. Its `ui` job runs `mise run ui:vendor:check` and `mise run test:ui`, with the vendored tarballs, the npm cache and Playwright's Chromium cached by the lockfiles that pin them, and uploads the test results and screenshots when it fails.

Workflow actions are pinned to full commit SHAs, with the version they were released as in a comment. Workflow checkouts don't keep their git credentials (`persist-credentials: false`), and the workflow can only read the repository. The mise version used by `jdx/mise-action` is pinned with the SHA-256 of its linux-x64 binary; bump both together. Workflows set `MISE_LOCKED`, so they only install the downloads and checksums in `mise.lock`. The Go build and golangci-lint caches are saved by runs on `main` under a key with their commit and job, and every run restores its job's newest one. Before a job saves its Go build cache, it drops the files its run didn't use, so the cache stays the size of one run and quick to restore. Go refreshes the time of a cache file it uses only when that time is more than an hour old, so each job dates the restored files two hours back first, and the files still older than 90 minutes at the end are the ones to drop.

The `build` workflow runs `mise run release:check`, `mise run release:snapshot` (linux binaries only) and `mise run test:image` on pushes to `main` and pull requests that change anything but documentation, tests and other workflows. The `vulncheck` workflow runs `mise run vulncheck` when Go code, `go.mod`, `go.sum` or `mise.toml` change, and every Monday. Dependabot opens one pull request a week per ecosystem with the minor and patch updates of the Go modules, the workflow actions, the `Dockerfile`'s base images, the UI's vendored files and Playwright, and one per major update. A bump of the vendored files only changes their pins: run `mise run ui:vendor` on its branch and commit the result.

## Releasing

Releases are made by hand from the `release` workflow on `main`, from the Actions tab or with `gh workflow run release.yml -f bump_type=patch` (or `minor` or `major`). The workflow takes the latest `vMAJOR.MINOR.PATCH` tag (`v0.0.0` when there is none), bumps it, runs the unit and integration tests on the commit, tags it, and runs GoReleaser, which:

- builds `tidepool` for Linux and macOS on amd64 and arm64, and publishes the archives and `checksums.txt` as a GitHub release;
- builds the image for `linux/amd64` and `linux/arm64` and pushes it to `ghcr.io/josegonzalez/tidepool` as `<version>`, and as `<major>.<minor>` and `latest` unless the version is a prerelease;
- builds the base server image (`images/base/Dockerfile`, the agent and sshd for the Docker example provider's prebaked images, PRD §7.3.5) the same way and pushes it to `ghcr.io/josegonzalez/tidepool-base` with the same tags;
- signs `checksums.txt` (as `checksums.txt.sigstore.json`) and both images with cosign's keyless mode, using the workflow's GitHub OIDC identity, so there is no signing key to keep.

If the goreleaser job fails after the tag is pushed, fix the cause and use "Re-run failed jobs" on the same run; a new run refuses a commit that already has a version tag. Tags that aren't plain `vMAJOR.MINOR.PATCH`, such as `v1.2.3-rc.1`, are ignored when working out the next version.

After the first release, make the new `tidepool` and `tidepool-base` packages on GHCR public once (each package's settings on GitHub, under "Change visibility"), since GHCR creates them private.

The version reaches the binary through `-ldflags "-X main.Version={{ .Version }}"` in `.goreleaser.yaml`: the tag without its `v`, or `<next patch>-SNAPSHOT-<commit>` for a snapshot. The image copies those same binaries, so `docker run --rm ghcr.io/josegonzalez/tidepool:<version> version` prints it.

To check a release's files and image:

```shell
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/josegonzalez/tidepool/\.github/workflows/release\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c checksums.txt
cosign verify ghcr.io/josegonzalez/tidepool:<version> \
  --certificate-identity-regexp '^https://github.com/josegonzalez/tidepool/\.github/workflows/release\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

`mise run release:snapshot` does the same build locally without publishing or signing, and loads one image per platform into Docker as `ghcr.io/josegonzalez/tidepool:<version>-amd64` and `-arm64`; building the arm64 image on an amd64 machine needs QEMU (Docker Desktop has it). `mise run test:image` then checks those images (`test/image/check.sh`): the binary, `tofu` and `mosh-server`, the default command starting the server (its `/healthz` answers 200) and `docker stop` stopping it with exit code 0, binding port 22 as `tidepool` and not without `NET_BIND_SERVICE`, secure mode being off, running under `--cap-drop ALL --user tidepool`, and a root-owned bind mount being given to `tidepool`. The `build` workflow sets `SNAPSHOT_LINUX_ONLY` to leave the macOS binaries out of its snapshot. The `Dockerfile` doesn't compile anything, since it copies the binaries GoReleaser built, so `docker build .` doesn't work on its own.

The image is Debian slim with `mosh` (for `mosh-server`), `tini` as PID 1, and OpenTofu, pinned in the `Dockerfile` by version and SHA-256 per architecture. Dependabot moves the base image digests; OpenTofu and the tools in `mise.toml` are bumped by hand. To bump OpenTofu, download the release's `tofu_<version>_SHA256SUMS` with its `.sig` and `.pem`, verify it with `cosign verify-blob --certificate-identity-regexp '^https://github.com/opentofu/opentofu/\.github/workflows/release\.yml@refs/heads/v<major>\.<minor>$' --certificate-oidc-issuer https://token.actions.githubusercontent.com --signature <file>.sig --certificate <file>.pem tofu_<version>_SHA256SUMS`, and copy the two `linux_amd64` and `linux_arm64` `.tar.gz` checksums into the `Dockerfile`. The workflows pin the images they run by digest too: `tonistiigi/binfmt` (QEMU, in `build.yml` and `release.yml`) and `moby/buildkit` (the buildx builder, in `release.yml`). To bump them, pick the new `qemu-vX.Y.Z` or `vX.Y.Z` tag, get its digest with `docker buildx imagetools inspect <image>:<tag>`, and update the `image:` and `driver-opts` lines.

The container starts as root, and `scripts/docker-entrypoint.sh` gives `/data` to the `tidepool` user (uid 65532) when needed and runs the server as that user with `NET_BIND_SERVICE` as an ambient capability (see PRD §15.2). Run CLI commands in a running container with `docker exec --user tidepool tidepool tidepool ...`.
