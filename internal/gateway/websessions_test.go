package gateway

import (
	"context"
	"strings"
	"testing"
)

// A web terminal's session counts against the user's sessions as any
// other does, and one past max_per_user is refused and audited as the
// web terminal's.
func TestWebSessionsCountAgainstMaxPerUser(t *testing.T) {
	t.Parallel()
	e, vera, tap := webEnv(t, func(c *envConfig) {
		c.policy = func(context.Context, Target) (SessionPolicy, error) { return SessionPolicy{MaxPerUser: 2}, nil }
	})
	ssh := command(t, e.mustDial("brave-otter", e.key(vera)), "hang")
	w, err := e.openWeb(e.ctx, vera, vmID)
	if err != nil {
		t.Fatal(err)
	}
	out := readWeb(w)
	_, _ = w.Write([]byte("hi"))
	out.waitFor(t, "hi")
	if n := e.gw.Sessions(vera.ID); n != 2 {
		t.Fatalf("%d sessions", n)
	}

	// A third, through the web terminal, is refused.
	want := "you have 2 sessions open through Tidepool, and at most 2 are allowed"
	third, err := e.openWeb(e.ctx, vera, vmID)
	if err == nil {
		got := readWeb(third).waitEnd(t)
		_ = third.Close()
		if !strings.Contains(got, want) {
			t.Errorf("third web session output %q", got)
		}
	} else if !strings.Contains(err.Error(), want) {
		t.Errorf("third web session = %v", err)
	}
	e.waitAudited("gateway.connect success  vera "+vmID, "gateway.refuse failure too_many_sessions vera "+vmID)
	refused := false
	for _, d := range e.webAudits() {
		if d["sessions"] != nil {
			refused = true
			if d["via"] != "web" {
				t.Errorf("refusal details %v: not via web", d)
			}
		}
	}
	if !refused {
		t.Error("the refusal wasn't audited")
	}

	// Closing the web session makes room.
	_ = w.Close()
	_ = tap.waitClosed(t)
	eventually(t, "one session", func() bool { return e.gw.Sessions(vera.ID) == 1 })
	_ = ssh.s.Close()
}
