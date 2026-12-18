// Package audit is Tidepool's audit log (PRD §7.27): who did what to which
// target, when, from where, and whether it worked, kept in the
// audit_events table for retention.audit (1 year by default).
//
// # Recording
//
// A handler that changes rows records its entry in the same write
// transaction with Recorder.RecordTx, so the change and its entry commit
// or roll back together:
//
//	err := st.Tx(ctx, func(tx *sql.Tx) error {
//		if err := updateUser(ctx, tx, u); err != nil {
//			return err
//		}
//		return rec.RecordTx(ctx, tx, audit.Entry{
//			Action: "user.update",
//			Target: audit.Target{Type: "user", ID: u.ID, Name: u.Username},
//			Before: before, After: after,
//		})
//	})
//
// Before and After are the object as maps or structs, compared as the JSON
// they marshal to, with the API's field names. The entry keeps only the keys that changed, plus id and name, and
// drops secrets (passwords, tokens, hashes, keys and the like) at any
// depth. Work outside a transaction, such as an automatic idle stop,
// records with Record, usually with the System actor.
//
// The actor, client address and request ID come from the context:
// Middleware puts them there for HTTP requests, authentication updates the
// actor with WithActor, and an Entry may name its own actor.
//
// # Write requests
//
// Middleware records every write request (any method but GET, HEAD and
// OPTIONS) that matched a route, so no write goes unrecorded. When the
// handler recorded an entry with RecordTx, a successful request adds
// nothing. Otherwise the request's entry is named by Annotate (and
// SetChange), or by its route pattern when the handler named nothing.
// Requests that fail (status 400 or above) are recorded as failures.
// Skip drops the entry of a write request that changed nothing.
//
// # Failures
//
// Failures go through an asynchronous writer that merges identical ones
// (same actor, request, action, target, status and error code) within a
// minute into one entry with a repeat count, and writes at most 20
// failure entries a minute per source, 80 for anonymous sources together
// and 120 in all; the rest are counted in an audit.failures_suppressed
// entry (see failures.go). Run drives the writer and retention.
//
// # Reading
//
// Search pages through entries newest first with filters, and Export
// streams them as CSV.
package audit

import (
	"context"
	"sync"

	"github.com/go-chi/chi/v5"
)

// Actor kinds.
const (
	// KindUser is a person signed in with a web session.
	KindUser = "user"
	// KindToken is a person acting through an API token.
	KindToken = "token"
	// KindSystem is Tidepool itself: idle stops, pool recycling,
	// retention and other automatic work.
	KindSystem = "system"
	// KindAgent is a server's or host's agent.
	KindAgent = "agent"
	// KindAnonymous is a request with no principal.
	KindAnonymous = "anonymous"
)

// Outcomes.
const (
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
)

// Actor is who did something.
type Actor struct {
	// Kind is one of the Kind constants.
	Kind string
	// ID is the user's id (for KindUser and KindToken), or the server's
	// or host's id for KindAgent.
	ID string
	// Name is what the entry shows, such as the username.
	Name string
	// TokenID is the API token used, for KindToken.
	TokenID string
}

// System is the actor of Tidepool's own automatic work.
var System = Actor{Kind: KindSystem, Name: "system"}

// anonymous is the actor of a request with no principal.
var anonymous = Actor{Kind: KindAnonymous, Name: "anonymous"}

// Target is what an entry acted on.
type Target struct {
	Type string
	ID   string
	Name string
}

type ctxKey int

const (
	actorKey ctxKey = iota
	requestKey
	pendingKey
)

// Request is what an entry records about the HTTP request it came from.
type Request struct {
	// ID is the request's X-Request-Id.
	ID string
	// ClientIP is the client's address.
	ClientIP string
	// Pattern is the method and route pattern, such as
	// "PATCH /api/users/{id}". Inside Middleware it is filled in from
	// the router when empty.
	Pattern string
	// method is the request's method, set by Middleware.
	method string
}

// WithRequest returns ctx carrying req, which entries recorded with ctx
// name.
func WithRequest(ctx context.Context, req Request) context.Context {
	return context.WithValue(ctx, requestKey, req)
}

// RequestFrom returns the request in ctx, or a zero Request. Inside
// Middleware, its Pattern is the route the router matched.
func RequestFrom(ctx context.Context) Request {
	req, _ := ctx.Value(requestKey).(Request)
	if req.Pattern == "" && req.method != "" {
		if rc := chi.RouteContext(ctx); rc != nil && rc.RoutePattern() != "" {
			req.Pattern = req.method + " " + rc.RoutePattern()
		}
	}
	return req
}

// WithActor returns ctx carrying a, the actor of entries recorded with
// it. When ctx belongs to a write request Middleware is recording, the
// request's entry takes a too, so authentication further down the chain
// names the actor of the whole request.
func WithActor(ctx context.Context, a Actor) context.Context {
	if p := pendingFrom(ctx); p != nil {
		p.mu.Lock()
		p.actor = a
		p.mu.Unlock()
	}
	return context.WithValue(ctx, actorKey, a)
}

// ActorFrom returns the actor in ctx, or an anonymous actor.
func ActorFrom(ctx context.Context) Actor {
	if a, ok := ctx.Value(actorKey).(Actor); ok {
		return a
	}
	if p := pendingFrom(ctx); p != nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.actor
	}
	return anonymous
}

// pending is the entry of one write request while its handler runs.
type pending struct {
	mu       sync.Mutex
	actor    Actor
	action   string
	target   Target
	details  map[string]any
	failed   string
	skip     bool
	recorded bool
}

func pendingFrom(ctx context.Context) *pending {
	p, _ := ctx.Value(pendingKey).(*pending)
	return p
}

// InWriteRequest reports whether ctx belongs to a write request
// Middleware is recording, so a refusal there is named with Annotate
// and recorded once, by Middleware, rather than with Record.
func InWriteRequest(ctx context.Context) bool { return pendingFrom(ctx) != nil }

// Annotate names the current write request's entry and adds its target
// and details. A later call merges: a non-empty action or target replaces
// the earlier one, and details merge with later values winning. It does
// nothing outside a recorded write request.
func Annotate(ctx context.Context, action string, target Target, details map[string]any) {
	p := pendingFrom(ctx)
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.annotate(action, target, details)
}

// annotate is Annotate with p.mu held.
func (p *pending) annotate(action string, target Target, details map[string]any) {
	if action != "" {
		p.action = action
	}
	if target != (Target{}) {
		p.target = target
	}
	if len(details) > 0 {
		if p.details == nil {
			p.details = map[string]any{}
		}
		for k, v := range details {
			p.details[k] = v
		}
	}
}

// SetChange adds a before/after diff to the current write request's
// entry; see Change.
func SetChange(ctx context.Context, before, after any) {
	Annotate(ctx, "", Target{}, Change(before, after))
}

// Fail marks the current write request as failed with a reason, for a
// handler that answers 2xx but reports a failed operation.
func Fail(ctx context.Context, reason string) {
	p := pendingFrom(ctx)
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.failed = reason
	p.annotate("", Target{}, map[string]any{"error": reason})
}

// Skip drops the current write request's entry, for a write route that
// changed nothing.
func Skip(ctx context.Context) {
	if p := pendingFrom(ctx); p != nil {
		p.mu.Lock()
		p.skip = true
		p.mu.Unlock()
	}
}
