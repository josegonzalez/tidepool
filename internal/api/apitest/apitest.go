// Package apitest checks HTTP responses against Tidepool's OpenAPI
// document (api/openapi.yaml) in tests. Every API test sends its requests
// through a Validator, so a response the spec doesn't describe - an
// undocumented path or status, a wrong content type, a body that doesn't
// match its schema - fails the test.
package apitest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
	"github.com/getkin/kin-openapi/routers/legacy"

	"github.com/josegonzalez/tidepool/api"
)

// Validator checks responses against the OpenAPI document. It is safe for
// concurrent use.
type Validator struct {
	doc    *openapi3.T
	router routers.Router
	// suffixed routes the paths whose last segment has text after its
	// parameter, such as /api/recordings/{id}.cast, which the legacy
	// router can't match.
	suffixed routers.Router
}

// Response is a response that passed validation, with its body read.
type Response struct {
	*http.Response
	Body []byte
}

// JSON decodes the body into v, failing tb when it can't.
func (r Response) JSON(tb testing.TB, v any) {
	tb.Helper()
	if err := json.Unmarshal(r.Body, v); err != nil {
		tb.Fatalf("apitest: decoding %s: %v", r.Body, err)
	}
}

// The event streams (§13.11) are text/event-stream and recordings
// (§7.15.2) application/x-asciicast, which kin-openapi has no decoder
// for; their schema is a string, so they decode as plain text.
func init() {
	openapi3filter.RegisterBodyDecoder("text/event-stream", openapi3filter.PlainBodyDecoder)
	openapi3filter.RegisterBodyDecoder("application/x-asciicast", openapi3filter.PlainBodyDecoder)
}

// load parses the embedded spec once for every test: parsing it is a large
// share of a small test's time under the race detector.
var load = sync.OnceValues(func() (*Validator, error) { return newValidator(api.Spec) })

// newValidator parses spec and builds its router. Routes match on the path
// alone, so a test server's address doesn't need to be one of the spec's
// servers.
func newValidator(spec []byte) (*Validator, error) {
	doc, err := openapi3.NewLoader().LoadFromData(spec)
	if err != nil {
		return nil, fmt.Errorf("loading the OpenAPI document: %w", err)
	}
	routed := *doc
	routed.Servers = nil
	router, err := legacy.NewRouter(&routed)
	if err != nil {
		return nil, fmt.Errorf("routing the OpenAPI document: %w", err)
	}
	suffixed, err := gorillamux.NewRouter(&routed)
	if err != nil {
		return nil, fmt.Errorf("routing the OpenAPI document: %w", err)
	}
	return &Validator{doc: doc, router: router, suffixed: suffixed}, nil
}

// New returns the Validator for the embedded OpenAPI document.
func New(tb testing.TB) *Validator {
	tb.Helper()
	v, err := load()
	if err != nil {
		tb.Fatalf("apitest: %v", err)
	}
	return v
}

// Doc returns the parsed OpenAPI document. Callers must not change it.
func (v *Validator) Doc() *openapi3.T { return v.doc }

// Serve sends req to h and validates the response.
func (v *Validator) Serve(tb testing.TB, h http.Handler, req *http.Request) Response {
	tb.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	resp := rec.Result()
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	v.Check(tb, req, resp.StatusCode, resp.Header, body)
	return Response{Response: resp, Body: body}
}

// Send sends req with c, a client of a running server, and validates the
// response.
func (v *Validator) Send(tb testing.TB, c *http.Client, req *http.Request) Response {
	tb.Helper()
	resp, err := c.Do(req)
	if err != nil {
		tb.Fatalf("apitest: %s %s: %v", req.Method, req.URL.Path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		tb.Fatalf("apitest: reading the response to %s %s: %v", req.Method, req.URL.Path, err)
	}
	v.Check(tb, req, resp.StatusCode, resp.Header, body)
	return Response{Response: resp, Body: body}
}

// Check fails tb unless the spec documents req's operation and the
// response (status, headers and body) matches it. Request bodies and
// security aren't checked: tests send invalid requests on purpose.
func (v *Validator) Check(tb testing.TB, req *http.Request, status int, header http.Header, body []byte) {
	tb.Helper()
	if err := v.check(req, status, header, body); err != nil {
		tb.Fatalf("apitest: %s %s -> %d: %v\nbody: %s", req.Method, req.URL.Path, status, err, body)
	}
}

func (v *Validator) check(req *http.Request, status int, header http.Header, body []byte) error {
	vreq := req.Clone(context.Background())
	vreq.Body = http.NoBody
	route, params, err := v.router.FindRoute(vreq)
	if err != nil {
		route, params, err = v.suffixed.FindRoute(vreq)
	}
	if err != nil {
		return fmt.Errorf("not in the OpenAPI document: %w", err)
	}
	in := &openapi3filter.RequestValidationInput{
		Request:    vreq,
		PathParams: params,
		Route:      route,
		Options: &openapi3filter.Options{
			AuthenticationFunc:        openapi3filter.NoopAuthenticationFunc,
			ExcludeRequestBody:        true,
			ExcludeRequestQueryParams: true,
		},
	}
	out := &openapi3filter.ResponseValidationInput{
		RequestValidationInput: in,
		Status:                 status,
		Header:                 header,
		Body:                   io.NopCloser(bytes.NewReader(body)),
		Options:                &openapi3filter.Options{IncludeResponseStatus: true, MultiError: true},
	}
	if err := openapi3filter.ValidateResponse(context.Background(), out); err != nil {
		return fmt.Errorf("does not match the OpenAPI document: %w", err)
	}
	// ValidateResponse skips the body of a response the spec gives no
	// content; such a response must have none.
	spec := route.Operation.Responses.Status(status)
	if spec == nil {
		spec = route.Operation.Responses.Default()
	}
	if spec != nil && spec.Value != nil && len(spec.Value.Content) == 0 && len(body) > 0 {
		return fmt.Errorf("has a body, but the OpenAPI document declares no content for %d", status)
	}
	return nil
}

// CheckSchema fails tb unless body is JSON matching the named component
// schema. Use it for responses to paths the spec can't list, such as the
// error a path that doesn't exist answers with.
func (v *Validator) CheckSchema(tb testing.TB, name string, body []byte) {
	tb.Helper()
	if err := v.checkSchema(name, body); err != nil {
		tb.Fatalf("apitest: %v\nbody: %s", err, body)
	}
}

func (v *Validator) checkSchema(name string, body []byte) error {
	ref := v.doc.Components.Schemas[name]
	if ref == nil || ref.Value == nil {
		return fmt.Errorf("the OpenAPI document has no schema %q", name)
	}
	var value any
	if err := json.Unmarshal(body, &value); err != nil {
		return fmt.Errorf("body is not JSON: %w", err)
	}
	if err := ref.Value.VisitJSON(value); err != nil {
		return fmt.Errorf("body does not match schema %s: %w", name, err)
	}
	return nil
}
