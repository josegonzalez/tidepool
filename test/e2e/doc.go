// Package e2e runs the built tidepool server end to end against the local
// Docker: a server created with the Docker example provider, whose agent
// joins and bootstraps, reached through the gateway with OpenSSH,
// recorded, stopped and started. Its tests have the e2e build tag; run
// them with `mise run e2e`.
package e2e

// Baseline for the CI time measurement of #266.
