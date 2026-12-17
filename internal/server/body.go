package server

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"
)

// BodyReadTimeout is how long a handler that reads a request body gives
// the client to send it, so a slow body can't hold a connection open.
const BodyReadTimeout = 10 * time.Second

// LimitBody gives the client BodyReadTimeout from now to send the rest of
// r's body, and caps the body at maxBytes, for handlers that read one.
// The deadline needs a connection that supports it; under httptest it is
// skipped.
func LimitBody(w http.ResponseWriter, r *http.Request, maxBytes int64) {
	// The error only says the writer can't set deadlines, as under
	// httptest; the size limit still applies.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(BodyReadTimeout))
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
}

// DecodeJSON reads r's body, which must be sent as application/json and
// be at most maxBytes, as one JSON value into v, refusing unknown fields.
// When it can't, it writes the error (415 unsupported_media_type, 413
// payload_too_large or 400 bad_request) and returns false. JSON endpoints
// require the content type so a cross-site form, which can only send
// text/plain, form or multipart bodies without a preflight, can't post
// one.
func DecodeJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, v any) bool {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		WriteError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "The body must be JSON, sent as application/json.")
		return false
	}
	LimitBody(w, r, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil && dec.Decode(new(json.RawMessage)) != io.EOF {
		err = errors.New("the body holds more than one JSON value")
	}
	if err == nil {
		return true
	}
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "The body is too large.")
		return false
	}
	WriteError(w, http.StatusBadRequest, "bad_request", "The body is not a valid JSON object for this endpoint.")
	return false
}
