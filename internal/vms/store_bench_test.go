package vms_test

import (
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// BenchmarkStoreRequests measures the store work of the requests a
// running installation serves most: listing servers, reading one, an
// agent's plan and an agent's heartbeat. Run it with
//
//	go test -race -gcflags='modernc.org/sqlite/lib=-race=false' -run '^$' -bench StoreRequests ./internal/vms
//
// as CI runs the tests, or without -race for production's cost.
func BenchmarkStoreRequests(b *testing.B) {
	e := vmstest.New(b, nil)
	e.KnownWithoutVolumes()
	ada := vms.Creator{UserID: vmstest.Ada, Username: "ada", Perms: anyTemplate}
	var ids []string
	for range 10 {
		v, job, err := e.Service.Create(e.Ctx, ada, vms.CreateRequest{})
		if err != nil {
			b.Fatal(err)
		}
		e.RunOK(job)
		if err := e.Bootstrap(v.ID); err != nil {
			b.Fatal(err)
		}
		ids = append(ids, v.ID)
	}
	ctx := b.Context()
	b.Run("list", func(b *testing.B) {
		for b.Loop() {
			if vs, err := e.Service.List(ctx, vms.Filter{OwnerID: vmstest.Ada}); err != nil || len(vs) != len(ids) {
				b.Fatalf("List = %d servers, %v", len(vs), err)
			}
		}
	})
	b.Run("get", func(b *testing.B) {
		i := 0
		for b.Loop() {
			if _, err := e.Service.Get(ctx, ids[i%len(ids)]); err != nil {
				b.Fatal(err)
			}
			i++
		}
	})
	b.Run("plan", func(b *testing.B) {
		i := 0
		for b.Loop() {
			if _, err := e.Service.Plan(ctx, ids[i%len(ids)], ""); err != nil {
				b.Fatal(err)
			}
			i++
		}
	})
	b.Run("heartbeat", func(b *testing.B) {
		i := 0
		for b.Loop() {
			// A server's heartbeats closer than 10 seconds apart are
			// dropped, so each round of the servers is 10s apart.
			if i%len(ids) == 0 {
				e.Clock.Advance(10 * time.Second)
			}
			if err := e.Service.Heartbeat(ctx, ids[i%len(ids)], vms.Heartbeat{Sessions: 1}); err != nil {
				b.Fatal(err)
			}
			i++
		}
		b.StopTimer()
		if v, err := e.Service.Get(ctx, ids[0]); err != nil || v.State != vms.StateRunning {
			b.Fatalf("after the heartbeats the server is %s, %v", v.State, err)
		}
	})
}
