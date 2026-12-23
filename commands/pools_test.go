package commands

import (
	"strings"
	"testing"
	"time"
)

// TestPoolsCLI lists the warm pools. It sets the environment and swaps
// stdout, so it isn't parallel.
func TestPoolsCLI(t *testing.T) {
	s := newServersAPI(t)
	s.useToken(t, "ada")
	if out := ok(t, "pools", "list"); !strings.Contains(out, "Pool budget: off a month; spent this month: unknown") {
		t.Errorf("pools list without pools = %q", out)
	}
	s.Fake.SetHourlyCents(100)
	s.Config.Quotas.PoolBudgetCents = 150
	tpl := s.CreateTemplate("warm", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"agent_install": "cloud_init", "pool": {"mode": "fixed", "size": 1}}`)
	if err := s.Service.Refill(s.Ctx); err != nil {
		t.Fatal(err)
	}
	s.RunAll()
	list, err := s.Service.PoolServers(s.Ctx, tpl.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("pool = %v, %v", list, err)
	}
	if err := s.Bootstrap(list[0].ID); err != nil {
		t.Fatal(err)
	}
	s.Clock.Advance(2 * time.Hour)
	out := ok(t, "pools", "list")
	for _, want := range []string{"warm", "fixed", "local", "$2.00", " ok", "Pool budget: $1.50 a month", "month resets"} {
		if !strings.Contains(out, want) {
			t.Errorf("pools list lacks %q: %q", want, out)
		}
	}
	if out := ok(t, "pools", "list", "--json"); !strings.Contains(out, `"exhausted": true`) {
		t.Errorf("pools list --json = %q", out)
	}
	s.Config.Quotas.PoolBudgetCents = -1
	if _, err := s.Store.DB().Exec(`INSERT INTO pool_status (template_id, failures) VALUES (?, 3)`, tpl.ID); err != nil {
		t.Fatal(err)
	}
	if out := ok(t, "pools", "list"); !strings.Contains(out, "can't fill") {
		t.Errorf("pools list of a failing pool = %q", out)
	}
	s.useToken(t, "bob")
	if out := fail(t, "pools", "list"); !strings.Contains(out, "admin") {
		t.Errorf("pools list as bob = %q", out)
	}
}

func TestShortDuration(t *testing.T) {
	t.Parallel()
	for d, want := range map[time.Duration]string{time.Minute: "1m", 2 * time.Hour: "2h", 49 * time.Hour: "2d"} {
		if got := shortDuration(d); got != want {
			t.Errorf("shortDuration(%v) = %q", d, got)
		}
	}
}
