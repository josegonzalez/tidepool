package api

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
)

func loadSpec(t *testing.T) *openapi3.T {
	t.Helper()
	doc, err := openapi3.NewLoader().LoadFromData(Spec)
	if err != nil {
		t.Fatalf("load spec: %v", err)
	}
	return doc
}

func TestSpecIsValid(t *testing.T) {
	t.Parallel()
	doc := loadSpec(t)
	if err := doc.Validate(context.Background()); err != nil {
		t.Fatalf("validate spec: %v", err)
	}
	if doc.OpenAPI != "3.0.3" {
		t.Fatalf("openapi version = %q, want 3.0.3", doc.OpenAPI)
	}
}

func TestSpecOperationsDocumented(t *testing.T) {
	t.Parallel()
	doc := loadSpec(t)
	seen := map[string]string{}
	for path, item := range doc.Paths.Map() {
		for method, op := range item.Operations() {
			where := method + " " + path
			if op.OperationID == "" {
				t.Errorf("%s has no operationId", where)
			} else if prev, ok := seen[op.OperationID]; ok {
				t.Errorf("operationId %s used by %s and %s", op.OperationID, prev, where)
			}
			seen[op.OperationID] = where
			if op.Summary == "" || op.Description == "" {
				t.Errorf("%s needs a summary and description", where)
			}
			if len(op.Tags) != 1 {
				t.Errorf("%s should have exactly one tag", where)
			}
		}
	}
}

// TestSpecConventions pins the PRD §13.1 and §13.14 conventions.
func TestSpecConventions(t *testing.T) {
	t.Parallel()
	doc := loadSpec(t)
	for _, path := range []string{"/healthz", "/metrics"} {
		op := doc.Paths.Find(path).GetOperation(http.MethodGet)
		if op == nil {
			t.Fatalf("GET %s missing", path)
		}
		if op.Security == nil || len(*op.Security) != 0 {
			t.Errorf("GET %s should need no authentication", path)
		}
	}
	for _, name := range []string{"sessionCookie", "bearerToken"} {
		if doc.Components.SecuritySchemes[name] == nil {
			t.Errorf("security scheme %s missing", name)
		}
	}
	if len(doc.Security) != 2 {
		t.Errorf("the default security should accept a session or a token; got %v", doc.Security)
	}
	limit := doc.Components.Parameters["Limit"].Value.Schema.Value
	if fmt.Sprint(limit.Default) != "50" || *limit.Max != 200 || *limit.Min != 1 {
		t.Errorf("limit = default %v, min %v, max %v; want 50, 1, 200", limit.Default, *limit.Min, *limit.Max)
	}
	for path, item := range doc.Paths.Map() {
		for method, op := range item.Operations() {
			for status, resp := range op.Responses.Map() {
				if resp.Value.Headers["X-Request-Id"] == nil {
					t.Errorf("%s %s %s doesn't declare X-Request-Id", method, path, status)
				}
			}
		}
	}
	for name, resp := range doc.Components.Responses {
		if resp.Value.Headers["X-Request-Id"] == nil {
			t.Errorf("response %s doesn't declare X-Request-Id", name)
		}
	}
	errSchema := doc.Components.Schemas["Error"].Value
	if err := errSchema.VisitJSON(map[string]any{"error": map[string]any{"code": "not_found", "message": "no", "details": map[string]any{}}}); err != nil {
		t.Errorf("a PRD error envelope is rejected: %v", err)
	}
	if err := errSchema.VisitJSON(map[string]any{"code": "not_found"}); err == nil {
		t.Error("an error without the envelope is accepted")
	}
}
