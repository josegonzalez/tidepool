package auth

import (
	"net/http"
	"testing"
)

// TestRehydrateRule checks that a developer's read token may fetch a
// recording back from the archive (PRD §7.16, §7.26.3), through the
// default rule, though the route is a POST.
func TestRehydrateRule(t *testing.T) {
	t.Parallel()
	const route = "POST /api/recordings/{id}/rehydrate"
	rule, ok := DefaultRules[route]
	if !ok {
		t.Fatalf("no default rule for %s", route)
	}
	if _, ok := DefaultRules["GET /api/recordings/{id}/rehydrate"]; !ok {
		t.Error("no default rule for the rehydrate status")
	}
	// The test routes serve POST /api/thing; it takes the rehydrate rule.
	e := newEnv(t, nil, func(o *Options) { o.Rules = map[string]Rule{"POST /api/thing": rule} })
	_, dev := e.signedIn("vera", RoleDeveloper)
	for _, scope := range []string{ScopeRead, ScopeVMControl} {
		value, _ := e.newToken(dev, dev, scope)
		b := e.browser()
		b.header.Set("Authorization", "Bearer "+value)
		if w := b.do(http.MethodPost, "/api/thing", ""); w.Code != http.StatusNoContent {
			t.Errorf("a developer's %s token = %d %s", scope, w.Code, w.Body)
		}
	}
	// An empty rule on a POST would have needed the admin scope.
	e2 := newEnv(t, nil, func(o *Options) { o.Rules = map[string]Rule{"POST /api/thing": {}} })
	_, dev2 := e2.signedIn("vera", RoleDeveloper)
	value, _ := e2.newToken(dev2, dev2, ScopeRead)
	b := e2.browser()
	b.header.Set("Authorization", "Bearer "+value)
	if w := b.do(http.MethodPost, "/api/thing", ""); w.Code != http.StatusForbidden {
		t.Errorf("a read token on an empty POST rule = %d", w.Code)
	}
}

// TestHoldRules checks that legal hold (PRD §7.30.4) is for admins.
func TestHoldRules(t *testing.T) {
	t.Parallel()
	for _, route := range []string{"PUT /api/recordings/{id}/hold", "DELETE /api/recordings/{id}/hold", "POST /api/recordings/holds",
		"POST /sessions/{id}/hold", "POST /sessions/holds"} {
		if rule, ok := DefaultRules[route]; !ok || !rule.Admin {
			t.Errorf("%s = %+v, %v; want an admin rule", route, rule, ok)
		}
	}
}
