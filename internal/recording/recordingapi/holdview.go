package recordingapi

import (
	"context"
	"net/http"
	"strings"
	"sync"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/query"
)

// Who sees legal holds (PRD §7.30.4): admins, and users whose permission
// sets give recordings.export all. For everyone else a recording shows
// no hold, its deletion dates read as not scheduled while it is held,
// and the held: search field is refused.

// Perms returns a user's permission sets' union.
type Perms func(ctx context.Context, userID string) (permissions.Permissions, error)

// FullView reports whether the principal sees legal holds and an export
// bundle's whole audit: an admin, or a user whose permission sets give
// recordings.export all. A failure to read the permission sets answers
// false.
func FullView(ctx context.Context, perms Perms, p *auth.Principal) bool {
	if p == nil {
		return false
	}
	if p.ActsAsAdmin() {
		return true
	}
	if perms == nil {
		return false
	}
	ps, err := perms(ctx, p.User.ID)
	return err == nil && ps.Recordings.Export == permissions.RecordingsAll
}

type holdsKey struct{}

// holdsView answers FullView for a request once, when first asked.
type holdsView struct {
	once sync.Once
	f    func() bool
	v    bool
}

// WithHolds returns ctx carrying whether its principal sees legal holds,
// read from the permission sets the first time SeesHolds asks.
func WithHolds(ctx context.Context, perms Perms) context.Context {
	p := auth.FromContext(ctx)
	return context.WithValue(ctx, holdsKey{}, &holdsView{f: func() bool { return FullView(ctx, perms, p) }})
}

// SeesHolds reports whether the caller in ctx sees legal holds: false
// unless WithHolds says so.
func SeesHolds(ctx context.Context) bool {
	h, _ := ctx.Value(holdsKey{}).(*holdsView)
	if h == nil {
		return false
	}
	h.once.Do(func() { h.v = h.f() })
	return h.v
}

// holdsMiddleware adds WithHolds to each request.
func holdsMiddleware(perms Perms) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(WithHolds(r.Context(), perms)))
		})
	}
}

// usesHeld reports whether the query names the held field.
func usesHeld(n query.Node) bool {
	switch x := n.(type) {
	case query.Group:
		for _, ch := range x.Children {
			if usesHeld(ch) {
				return true
			}
		}
	case query.Leaf:
		return x.Path == "" && strings.EqualFold(x.Field, "held")
	}
	return false
}

// HeldRefusal is why a search naming held: is refused for a caller who
// doesn't see legal holds.
const HeldRefusal = "the held field is only for those who see legal holds"
