package commands

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// testOffboardingCLI runs the offboarding and transfer commands against
// TestCLI's server as its admin token: otto is made and disabled, then
// his date is moved and his data held and released.
func testOffboardingCLI(t *testing.T, admin *apiSession) {
	t.Helper()
	var otto gen.User
	admin.do(http.MethodPost, "/api/users", gen.UserCreate{Username: "otto", Password: "otto's long password", Role: gen.RoleDeveloper},
		&otto, http.StatusCreated)
	if out := fail(t, "users", "hold", "otto", "--reason", "case"); !strings.Contains(out, "isn't disabled") {
		t.Errorf("hold an enabled user = %q", out)
	}
	admin.do(http.MethodPost, "/api/users/"+otto.Id+"/disable", nil, nil, http.StatusOK)
	if out := ok(t, "users", "offboard-date", "otto", "--in", "90d"); !strings.Contains(out, "User otto: its data is deleted after") {
		t.Errorf("offboard-date --in = %q", out)
	}
	if out := ok(t, "users", "offboard-date", "otto", "--at", "2030-01-02T00:00:00Z", "--json"); !strings.Contains(out, `"volumes_delete_after": "2030-01-02`) {
		t.Errorf("offboard-date --at = %q", out)
	}
	for _, args := range [][]string{{}, {"--in", "1d", "--at", "2030-01-02T00:00:00Z"}, {"--in", "soon"}, {"--in", "-1d"}, {"--at", "tomorrow"}} {
		fail(t, append([]string{"users", "offboard-date", "otto"}, args...)...)
	}
	fail(t, "users", "offboard-date", "nobody", "--in", "1d")
	if out := fail(t, "users", "hold", "otto"); !strings.Contains(out, "no reason given") {
		t.Errorf("hold without a reason = %q", out)
	}
	if out := ok(t, "users", "hold", "otto", "--reason", "legal hold"); !strings.Contains(out, "its data is held: \"legal hold\"") {
		t.Errorf("hold = %q", out)
	}
	if out := ok(t, "users", "release", "otto"); !strings.Contains(out, "its data is deleted after") {
		t.Errorf("release = %q", out)
	}
	if out := fail(t, "users", "release", "otto"); !strings.Contains(out, "no offboarding hold") {
		t.Errorf("release twice = %q", out)
	}
	if out := fail(t, "volumes", "transfer", "otto", "vera"); !strings.Contains(out, "no volumes") {
		t.Errorf("transfer nothing = %q", out)
	}
	fail(t, "volumes", "transfer", "otto", "vera", "--override-quota")
	fail(t, "volumes", "transfer", "nobody", "vera")
	fail(t, "volumes", "transfer", "otto", "nobody")
}

func TestOffboardText(t *testing.T) {
	t.Parallel()
	at := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		u    gen.User
		want string
	}{
		{gen.User{}, "it isn't disabled"},
		{gen.User{VolumesDeleteAfter: &at}, "deleted after"},
		{gen.User{VolumesDeleteAfter: &at, OffboardHold: &gen.OffboardHold{Reason: "case"}}, `held: "case"`},
		{gen.User{OffboardedAt: &at}, "its data was deleted"},
	} {
		if got := offboardText(c.u); !strings.Contains(got, c.want) {
			t.Errorf("%+v = %q", c.u, got)
		}
	}
}

func TestTransferText(t *testing.T) {
	t.Parallel()
	over := "storage 1G"
	out := gen.VolumeTransfer{Volumes: 2, Snapshots: 1, SyncHome: true, StorageBytes: 1 << 30, QuotaOverride: &over}
	if got := transferText(out); got != "2 volume(s), 1 snapshot(s), the sync home and its snapshots (moving in a job) (1G)" {
		t.Errorf("transferText = %q", got)
	}
	if got := quotaOverrideText(out); got != "; past the storage quota: storage 1G" {
		t.Errorf("quotaOverrideText = %q", got)
	}
	if got := quotaOverrideText(gen.VolumeTransfer{}); got != "" {
		t.Errorf("no override = %q", got)
	}
}
