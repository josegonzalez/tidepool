package tofu

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

// A server that takes over another resource's instance gets its sealed
// record, opened and listed under the server's own key.
func TestMovedRecordsOpen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := storetest.New(t)
	cfg := config.Default()
	svc := providers.New(providers.Options{Store: st, Config: func() *config.Config { return cfg }, Rekey: Rekey(testKey())})
	labels := map[string]string{"tidepool.installation": "inst", "tidepool.vm": "a"}
	if err := saveRecord(ctx, st, testKey(), "pid/vm:a", &record{Vars: map[string]any{}, InstanceID: "i-1", Labels: labels},
		time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`INSERT INTO provider_state (resource_key, kind, state, updated_at) VALUES ('pid/vm:a', ?, '{}', ?)`,
		StateKindTofu, time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	move := func(from, to string) error {
		return st.Tx(ctx, func(tx *sql.Tx) error { return svc.MoveStateTx(ctx, tx, "pid", from, to) })
	}
	if err := move("vm:a", "vm:b"); err != nil {
		t.Fatal(err)
	}
	if rec, err := loadRecord(ctx, st, testKey(), "pid/vm:b"); err != nil || rec == nil || rec.InstanceID != "i-1" {
		t.Fatalf("moved record = %+v, %v", rec, err)
	}
	if rec, err := loadRecord(ctx, st, testKey(), "pid/vm:a"); err != nil || rec != nil {
		t.Errorf("record left behind = %+v, %v", rec, err)
	}
	list, err := listInstances(ctx, st, testKey(), "pid", map[string]string{"tidepool.installation": "inst"})
	if err != nil || len(list) != 1 || list[0].InstanceID != "i-1" {
		t.Fatalf("listed %+v, %v", list, err)
	}
	var tofuState string
	if err := st.DB().QueryRow(`SELECT state FROM provider_state WHERE resource_key = 'pid/vm:b' AND kind = ?`, StateKindTofu).
		Scan(&tofuState); err != nil || tofuState != "{}" {
		t.Errorf("tofu state = %q, %v", tofuState, err)
	}

	// An unsealed record moves as it is; one that can't be opened stops
	// the move.
	if err := saveRecord(ctx, st, nil, "pid/vm:c", &record{Vars: map[string]any{}, InstanceID: "i-2"}, time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	if err := move("vm:c", "vm:d"); err != nil {
		t.Fatal(err)
	}
	if rec, err := loadRecord(ctx, st, testKey(), "pid/vm:d"); err != nil || rec == nil || rec.InstanceID != "i-2" {
		t.Fatalf("moved unsealed record = %+v, %v", rec, err)
	}
	if _, err := st.DB().Exec(`UPDATE provider_state SET state = 'v1:garbage' WHERE resource_key = 'pid/vm:b' AND kind = ?`,
		StateKindInputs); err != nil {
		t.Fatal(err)
	}
	if err := move("vm:b", "vm:e"); err == nil {
		t.Error("moved a record that can't be opened")
	}
}
