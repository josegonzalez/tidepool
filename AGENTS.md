# Agent rules for Tidepool

These rules apply to every agent working on this repository. They add to the shared orchestration brief; where they disagree, this file wins.

## Before you start

- Read the PRD sections your issue names in `docs/internals/PRD.md`, and `docs/internals/IMPLEMENTATION-STATUS.md`.
- Read the milestone issue and the umbrella issue your issue belongs to.
- Implement with the `implement-issue` skill and your issue number.

## Stack

- Go, with the toolchain pinned by mise (`mise.toml`, `mise.lock`). Run tasks with `mise run <task>`.
- One binary, `tidepool`, built on `github.com/josegonzalez/cli-skeleton` (v0.27 API). CLI commands live in `commands/`, one file per command, and `cmd/tidepool/main_test.go` runs `commandtest.ValidateCommands`. Nested commands use space-separated names (`"hosts list"`).
- `github.com/go-chi/chi/v5` for HTTP, `modernc.org/sqlite` with hand-written embedded migrations, `log/slog` for server logs, `golang.org/x/crypto/ssh` for the gateway, stdlib `html/template` with HTMX and Alpine for the UI.
- The JSON API is described in `api/openapi.yaml`. Models are generated with oapi-codegen (`mise run generate`), and API tests validate every response against the spec.

## Tests

- Stdlib `testing` only. No testify or mocking libraries. Prefer real in-memory or temp-dir implementations over mocks, and shared conformance suites for interfaces with several implementations.
- Inject time through `internal/clock`; never sleep to wait for a timer.
- `t.Parallel()` by default, except in tests that change globals or call `t.Setenv`.
- Unit tests run with the race detector. Only the SQLite engine (`modernc.org/sqlite/lib`) is built without its instrumentation, since that was most of the tests' CPU time; never widen the pattern or leave any other package out (`docs/development.md` says why).
- Unit coverage must stay at or above 95% in total (`mise run coverage`). Only `cmd/tidepool/main.go` and generated code are excluded. New code comes with tests that keep its package at or above the gate.
- Before you push: `mise run lint`, and the quick tier, `mise run test:quick` with the packages you touched and those that use what you changed, all through the `quick` lock. When your change touches what the integration, UI, Docker or end-to-end suites cover, run the tests that cover it, not the whole suite. CI runs every suite in full, with the race detector and the coverage gate, on each push, so don't run the full tier locally. When CI fails, reproduce the failing test locally, fix it, and push again. Nothing merges until CI is green on the pull request's last commit. Use the `full-test` lock only for a full suite you need locally to reproduce a failure or take a measurement.
- Shell scripts get shellcheck and bats tests (`mise run test:bats`).
- CI test runs have a total runtime target of 10 minutes, added up across every test job in a run (unit, coverage, bats, integration, UI and end-to-end). Check the job durations on your PR. If your change would push the total above 10 minutes, stop and tell the lead why it's needed and what you tried; the user confirms before it merges.

## The PRD

- The PRD is the specification. When your implementation deviates from it (a behavior, a default, an endpoint, a name), update `docs/internals/PRD.md` in the same PR and add a note in `docs/internals/notes/<issue>-<slug>.md` (see `docs/internals/notes/README.md`).
- When the PRD is silent or ambiguous on something the user would care about, ask the lead instead of guessing.
- Tick your item in `docs/internals/IMPLEMENTATION-STATUS.md` in your PR.

## Writing

- Sentence case for headers. Never use em dashes; use a spaced hyphen ` - ` instead.
- Commits: semantic, no scope, at most 60 characters, optionally one terse paragraph body with inline code in backticks. No bullets, headers or manual line breaks.
- PR bodies: plain paragraphs, no bullets, headers, test plans or changes sections, no implementation details beyond what a reviewer needs. Include `Fixes #<issue>` and `Part of #<milestone>`.

## Never

- Never spawn sub-agents or forks.
- Never commit `tmp/`.
- Never weaken the coverage gate, lint config or CI to make a PR pass.
