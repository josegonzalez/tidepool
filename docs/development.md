# Development

This page is for people working on Tidepool itself. The specification is the [product requirements document](internals/PRD.md), the order work happens in is the [implementation plan](internals/IMPLEMENTATION-PLAN.md), and the rules for changes (tests, coverage, the PRD, commits and pull requests) are in [`AGENTS.md`](../AGENTS.md).

## Setup

The project uses [mise](https://mise.jdx.dev/) to pin its tools (Go, golangci-lint, shellcheck and bats) and to run tasks. `mise.lock` records each tool's download URL and checksum for Linux and macOS on x64 and arm64, and `mise install` checks downloads against it. It needs mise 2026.11.0 or later.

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
| `mise run coverage` | Runs every unit test with the race detector and a coverage profile, and fails below 95% in total (see [the coverage gate](#the-coverage-gate)). |
| `mise run lint` | Runs golangci-lint (`lint:go`) and shellcheck (`lint:shell`). |
| `mise run generate` | Regenerates generated code (`go generate ./...`). Run it after changing a generator's input, and commit the result. |
| `mise run test:bats` | Runs the shell script tests in `test/bats/`. |
| `mise run integration` | Runs the integration tests in `test/integration/` (build tag `integration`). |
| `mise run test:ui` | Runs the browser tests. A placeholder until #26 adds the suite. |
| `mise run docs` | Builds the documentation site. A placeholder until #84 adds it. |

## Test tiers

- **Quick**, while working: `mise run test:quick` with the packages you touched.
- **Full**, before opening a pull request and after a rebase that touched shared code: `mise run lint`, `mise run test` and `mise run coverage`, plus `mise run test:bats` when shell scripts changed.
- **Integration and UI**, when a change touches what they cover: `mise run integration` and `mise run test:ui`.

Tests use the standard library's `testing` package only, with no assertion or mocking libraries; prefer real in-memory or temp-dir implementations to mocks. A test starts with `t.Parallel()` unless it changes something the whole process shares, such as a package variable or an environment variable with `t.Setenv`.

Code that reads the time or waits on timers takes an `internal/clock.Clock`. Production code uses `clock.New()`, and tests use `clock.NewFake(start)`, move time with `Advance` or `Set`, and use `BlockUntil` to know the code under test has started waiting. Tests never sleep to wait for a timer.

## The coverage gate

`scripts/coverage.sh` (run by `mise run coverage`) runs `go test -race` with a coverage profile, prints the coverage of each package and the total, and fails when the total is below `COVERAGE_THRESHOLD` percent, 95.0 by default. CI runs it at 95.0. Packages without tests count as 0%. Only `cmd/tidepool/main.go` and generated files (those with the standard `// Code generated ... DO NOT EDIT.` line) are left out of the total. The filtered profile is written to `coverage.out` (or `COVERAGE_PROFILE`), so `go tool cover -html=coverage.out` shows what is not covered.

New code comes with tests that keep its package, and the total, at or above the gate. Keep `cmd/tidepool/main.go` trivial: command wiring lives in `commands.Commands`, which is tested.

## Layout

| Path | What it holds |
| --- | --- |
| `cmd/tidepool/` | The `main` package: it calls `command.Main` from [cli-skeleton](https://github.com/josegonzalez/cli-skeleton) with `commands.Commands`. `main_test.go` runs `commandtest.ValidateCommands`. |
| `commands/` | One file per CLI command, and `Commands`, which registers them by space-separated name (`"hosts list"`). |
| `internal/` | The server's packages, such as `internal/clock`. |
| `scripts/` | Shell scripts used by tasks and CI, each with bats tests in `test/bats/`. |
| `test/integration/` | Integration tests that build and run the binary. |
| `test/bats/` | bats tests for `scripts/`. |
| `docs/` | Documentation, with design and process docs in `docs/internals/`. |

The version is set at build time with `-ldflags "-X main.Version=<version>"`. Without it, `internal/buildinfo` reports the module version Go recorded in the binary (from `go install` or a build in a git checkout), or `dev`.

## Continuous integration

The `ci` workflow runs on every push to `main` and every pull request; a new push to a pull request cancels its older run. Its `test` job checks that `mise.lock` matches `mise.toml` (`mise lock --check`), runs `mise run generate` and fails if that changes or adds files, then runs `mise run lint`, `mise run coverage` at 95.0 and `mise run test:bats`. Its `integration` job runs `mise run integration`.

Workflow actions are pinned to full commit SHAs, with the version they were released as in a comment. Workflow checkouts don't keep their git credentials (`persist-credentials: false`), and the workflow can only read the repository. The mise version used by `jdx/mise-action` is pinned with the SHA-256 of its linux-x64 binary; bump both together. Workflows set `MISE_LOCKED`, so they only install the downloads and checksums in `mise.lock`. The Go build and golangci-lint caches are saved by runs on `main` under a key with their commit and job, and every run restores its job's newest one.
