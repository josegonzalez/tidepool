package audit

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

// maxErrorBody is how much of a failed response Middleware reads for its
// error code.
const maxErrorBody = 4 << 10

// MiddlewareOptions says how Middleware learns about a request.
type MiddlewareOptions struct {
	// ClientIP returns the client's address. Nil records none.
	ClientIP func(r *http.Request) string
	// RequestID returns the request's ID from its context. Nil records
	// none.
	RequestID func(ctx context.Context) string
}

// readMethods are the methods that never change anything.
var readMethods = map[string]bool{http.MethodGet: true, http.MethodHead: true, http.MethodOptions: true}

// Middleware records the write requests that pass through it (see the
// package doc). Use it on a chi router, inside the request ID middleware.
// Every request's context carries its Request, so entries recorded by the
// handler name the client and request ID.
func (r *Recorder) Middleware(o MiddlewareOptions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			info := Request{method: req.Method}
			if o.ClientIP != nil {
				info.ClientIP = o.ClientIP(req)
			}
			if o.RequestID != nil {
				info.ID = o.RequestID(req.Context())
			}
			ctx := WithRequest(req.Context(), info)
			if readMethods[req.Method] {
				next.ServeHTTP(w, req.WithContext(ctx))
				return
			}
			p := &pending{actor: ActorFrom(ctx)}
			ctx = context.WithValue(ctx, pendingKey, p)
			ww := middleware.NewWrapResponseWriter(w, req.ProtoMajor)
			body := &capped{}
			ww.Tee(body)
			finished := false
			defer func() {
				status := ww.Status()
				if !finished {
					// The handler panicked; the server answers 500.
					status = http.StatusInternalServerError
				}
				if status == 0 {
					status = http.StatusOK
				}
				r.finish(ctx, req, p, info, status, body)
			}()
			next.ServeHTTP(ww, req.WithContext(ctx))
			finished = true
		})
	}
}

// finish records a write request once its handler has returned.
func (r *Recorder) finish(ctx context.Context, req *http.Request, p *pending, info Request, status int, body *capped) {
	rc := chi.RouteContext(req.Context())
	if rc == nil || rc.RoutePattern() == "" {
		// No route matched: a request to a path that doesn't exist
		// changed nothing.
		return
	}
	info.Pattern = req.Method + " " + rc.RoutePattern()
	p.mu.Lock()
	skip, recorded, failed := p.skip, p.recorded, p.failed
	a, action, target, details := p.actor, p.action, p.target, p.details
	p.mu.Unlock()
	failure := status >= 400 || failed != ""
	if skip || (recorded && !failure) {
		return
	}
	if action == "" {
		action = info.Pattern
	}
	outcome, code := OutcomeSuccess, ""
	if failure {
		outcome = OutcomeFailure
		if status >= 400 {
			code = body.errorCode()
		}
	}
	ev := newEvent(r.clock.Now(), a, info, action, outcome, target, details, status, code)
	if failure {
		r.enqueueFailure(ev, failureKey(ev, ""))
		return
	}
	err := r.store.Tx(context.WithoutCancel(ctx), func(tx *sql.Tx) error {
		return insert(context.WithoutCancel(ctx), tx, ev)
	})
	if err != nil {
		r.log.Warn("audit: recording a request failed", slog.String("action", ev.Action),
			slog.String("request_id", info.ID), slog.String("error", err.Error()))
	}
}

// capped keeps the first maxErrorBody bytes written to it.
type capped struct{ bytes.Buffer }

func (c *capped) Write(b []byte) (int, error) {
	if room := maxErrorBody - c.Len(); room > 0 {
		c.Buffer.Write(b[:min(room, len(b))])
	}
	return len(b), nil
}

// errorCode returns the code of a PRD §13.1 error body, or "".
func (c *capped) errorCode() string {
	var e struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(c.Bytes(), &e) != nil {
		return ""
	}
	return strings.TrimSpace(e.Error.Code)
}
