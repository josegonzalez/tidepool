package quotas_test

import (
	"math"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// TestVolumesCostInTheMonth checks a user's month cost counts their
// volumes (§7.21.2): the ledger's volume periods this month, and each
// volume's open period at its monthly rate over 730 hours, from the
// month's start at the earliest.
func TestVolumesCostInTheMonth(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	monthStart := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	// A volume accruing since last month at 730 cents a month (1 an
	// hour), one since an hour ago at 1460, and one without a rate.
	for _, v := range []struct {
		id      string
		since   time.Time
		monthly any
	}{{"a", monthStart.Add(-48 * time.Hour), 730}, {"b", vmstest.Start.Add(-time.Hour), 1460}, {"c", vmstest.Start, nil}} {
		e.exec(`INSERT INTO volumes (id, kind, owner_id, vm_name, provider_id, region, size_bytes, state, monthly_cents, accrued_at,
			created_at, updated_at) VALUES (?, 'data', ?, ?, 'config:fake', 'local', 1, 'available', ?, ?, ?, ?)`,
			v.id, vmstest.Bob, v.id, v.monthly, v.since, vmstest.Start, vmstest.Start)
	}
	// The ledger has a period this month and one last month.
	e.exec(`INSERT INTO cost_ledger (volume_id, period_start, period_end, hourly_cents, estimate_cents, billed_to) VALUES
		('a', ?, ?, 1, 7, ?), ('a', ?, ?, 1, 100, ?)`,
		monthStart, monthStart.Add(7*time.Hour), vmstest.Bob, monthStart.Add(-100*time.Hour), monthStart, vmstest.Bob)
	st, err := e.Quotas.Status(e.Ctx, vmstest.Bob)
	e.check(err)
	// 7 from the ledger, 16 days and 12 hours of a's open period, and 2
	// from b's hour.
	want := 7 + (16*24 + 12) + 2.0
	if !st.Usage.CostKnown || math.Abs(st.Usage.CostCents-want) > 0.01 || st.Usage.VMHours != 0 {
		t.Errorf("usage = %+v, want %v cents", st.Usage, want)
	}
}

// What the provider never said it made, and may not exist, counts neither
// while it is lost nor while it is deleted; what it made counts until it is
// gone, and while the provider can't delete it.
func TestLostStorage(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for i, r := range []struct {
		id, state, err any
	}{{nil, "lost", ""}, {nil, "deleting", ""}, {nil, "lost", quotas.ErrorUndeletable}, {"v", "lost", ""},
		{"v", "deleting", ""}, {"v", "lost", quotas.ErrorUndeletable}} {
		e.exec(`INSERT INTO volumes (id, kind, owner_id, vm_name, provider_id, region, provider_volume_id, size_bytes, state, error,
			created_at, updated_at) VALUES (?, 'data', ?, ?, 'config:fake', 'local', ?, ?, ?, ?, ?, ?)`,
			i, vmstest.Bob, i, r.id, 1<<i, r.state, r.err, vmstest.Start, vmstest.Start)
	}
	st, err := e.Quotas.Status(e.Ctx, vmstest.Bob)
	e.check(err)
	if want := int64(1<<4 + 1<<5); st.Usage.StorageBytes != want {
		t.Errorf("storage = %b, want %b", st.Usage.StorageBytes, want)
	}
}

func TestBadVolumeRowsFailReads(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.exec(`INSERT INTO volumes (id, kind, owner_id, vm_name, provider_id, region, size_bytes, state, monthly_cents, accrued_at,
		created_at, updated_at) VALUES ('a', 'data', ?, 'a', 'config:fake', 'local', 1, 'available', 1, 'garbage', ?, ?)`,
		vmstest.Bob, vmstest.Start, vmstest.Start)
	if _, err := e.Quotas.Status(e.Ctx, vmstest.Bob); err == nil {
		t.Error("Status() read a bad volume row")
	}
}
