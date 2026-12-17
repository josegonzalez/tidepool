package commands

import (
	"context"
	"net/http"
	"sort"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
)

// TestEveryRouteHasARule walks the server's real router: a route without
// an access rule would be refused for everyone, and a rule without a
// route is stale.
func TestEveryRouteHasARule(t *testing.T) {
	t.Parallel()
	st := newServerTest(t, "server:\n  http_listen: \":8383\"\n  metrics_listen: \"off\"\n")
	type hooked struct {
		h    http.Handler
		rule func(string) (auth.Rule, bool)
	}
	got := make(chan hooked, 1)
	st.cmd.routesHook = func(h http.Handler, rule func(string) (auth.Rule, bool)) { got <- hooked{h, rule} }
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- st.cmd.run(ctx) }()
	var hk hooked
	select {
	case hk = <-got:
	case err := <-done:
		t.Fatalf("run = %v before the router was built", err)
	}
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("run = %v", err)
		}
	}()
	routes, ok := hk.h.(chi.Routes)
	if !ok {
		t.Fatalf("the handler is a %T, not a chi router", hk.h)
	}
	seen := map[string]bool{}
	err := chi.Walk(routes, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if method == http.MethodHead {
			// GetHead answers HEAD as GET.
			return nil
		}
		key := method + " " + route
		seen[key] = true
		if _, ok := hk.rule(key); !ok {
			t.Errorf("%s has no access rule in auth.DefaultRules", key)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var stale []string
	for key := range auth.DefaultRules {
		if !seen[key] {
			stale = append(stale, key)
		}
	}
	sort.Strings(stale)
	for _, key := range stale {
		t.Errorf("auth.DefaultRules has %s, which no route serves", key)
	}
}
