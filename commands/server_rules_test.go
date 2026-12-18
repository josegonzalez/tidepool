package commands

import (
	"context"
	"net/http"
	"sort"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
)

// TestEveryRouteHasARule walks the server's real routers, the main one
// and the agent listener's, each on its own: a route without an access
// rule would be refused for everyone, a rule without a route is stale,
// and an agent rule (a join token or a client certificate) belongs on
// the agent listener and nowhere else.
func TestEveryRouteHasARule(t *testing.T) {
	t.Parallel()
	st := newServerTest(t, "server:\n  http_listen: \":8383\"\n  metrics_listen: \"off\"\n")
	type hooked struct {
		routers []http.Handler
		rule    func(string) (auth.Rule, bool)
	}
	got := make(chan hooked, 1)
	st.cmd.routesHook = func(routers []http.Handler, rule func(string) (auth.Rule, bool)) { got <- hooked{routers, rule} }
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
	if len(hk.routers) != 2 {
		t.Fatalf("got %d routers, want the main and the agent listener's", len(hk.routers))
	}
	for i, name := range []string{"main", "agent"} {
		agent := name == "agent"
		seen := walkRules(t, name, hk.routers[i], hk.rule, agent)
		var stale []string
		for key, r := range auth.DefaultRules {
			if (r.JoinToken || r.Agent) == agent && !seen[key] {
				stale = append(stale, key)
			}
		}
		sort.Strings(stale)
		for _, key := range stale {
			t.Errorf("auth.DefaultRules has %s, which the %s router doesn't serve", key, name)
		}
	}
}

// walkRules checks every route of a router has a rule, of the agent
// kind on the agent listener and of another kind elsewhere, and returns
// the routes.
func walkRules(t *testing.T, name string, h http.Handler, rule func(string) (auth.Rule, bool), agent bool) map[string]bool {
	t.Helper()
	routes, ok := h.(chi.Routes)
	if !ok {
		t.Fatalf("the %s handler is a %T, not a chi router", name, h)
	}
	seen := map[string]bool{}
	err := chi.Walk(routes, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if method == http.MethodHead {
			// GetHead answers HEAD as GET.
			return nil
		}
		key := method + " " + route
		seen[key] = true
		r, ok := rule(key)
		switch {
		case !ok:
			t.Errorf("%s on the %s router has no access rule in auth.DefaultRules", key, name)
		case (r.JoinToken || r.Agent) != agent:
			t.Errorf("%s on the %s router has a rule for the other router", key, name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return seen
}
