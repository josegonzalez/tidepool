// Package api embeds Tidepool's OpenAPI document, the contract of its HTTP
// API (PRD §13). Models are generated from it into internal/api/gen with
// `mise run generate`.
package api

import _ "embed"

// Spec is the OpenAPI 3.0.3 document describing the HTTP API.
//
//go:embed openapi.yaml
var Spec []byte
