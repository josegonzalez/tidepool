// Package gen holds the Go types generated from api/openapi.yaml. Run
// `mise run generate` after changing the spec, and commit the result.
package gen

//go:generate go tool oapi-codegen -config ../../../api/oapi-codegen.yaml ../../../api/openapi.yaml
