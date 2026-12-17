package providertest

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers"
)

func TestFakeConforms(t *testing.T) {
	t.Parallel()
	Run(t, func(*testing.T) providers.Provider { return &Fake{} })
	RunInterrupted(t, func(*testing.T) (providers.Provider, Hang) {
		f := &Fake{}
		return f, f.HangNext()
	})
}

func TestFakeHangReleased(t *testing.T) {
	t.Parallel()
	f := &Fake{}
	h := f.HangNext()
	h.Request = &providers.Request{Mode: providers.ModeSizes}
	done := callAsync(context.Background(), f, h)
	<-h.Started
	h.Release()
	if err := <-done; err != nil {
		t.Errorf("released: %v", err)
	}
}

func TestFakeFailNext(t *testing.T) {
	t.Parallel()
	f := &Fake{Name: "x"}
	custom := &providers.Error{Provider: "x", Mode: providers.ModeRegions, Kind: providers.KindTimeout}
	f.FailNext(providers.ModeRegions, errors.New("boom"), custom)
	ctx := context.Background()
	req := providers.Request{Mode: providers.ModeRegions}
	_, err := f.Call(ctx, req)
	var pe *providers.Error
	if !errors.As(err, &pe) || pe.Kind != providers.KindExit || pe.Provider != "x" || pe.Err.Error() != "boom" {
		t.Errorf("first: err = %v", err)
	}
	if _, err := f.Call(ctx, req); !errors.Is(err, custom) {
		t.Errorf("second: err = %v", err)
	}
	if _, err := f.Call(ctx, req); err != nil {
		t.Errorf("third: err = %v", err)
	}
	if got := len(f.Calls()); got != 3 {
		t.Errorf("calls = %d", got)
	}
}

func TestFakeChecksState(t *testing.T) {
	t.Parallel()
	f := &Fake{}
	ctx := context.Background()
	resp, err := f.Call(ctx, providers.Request{Mode: providers.ModeCreate})
	if err != nil {
		t.Fatal(err)
	}
	var created providers.CreateResult
	if err := resp.Decode(&created); err != nil {
		t.Fatal(err)
	}
	for _, state := range []json.RawMessage{nil, json.RawMessage(`{"instance_id":"other"}`), json.RawMessage(`[`)} {
		if _, err := f.Call(ctx, providers.Request{Mode: providers.ModeStatus, InstanceID: created.InstanceID, State: state}); err == nil {
			t.Errorf("state %s: no error", state)
		}
	}
	// Starting an instance that is gone fails.
	if _, err := f.Call(ctx, providers.Request{Mode: providers.ModeStart, InstanceID: "i-99"}); err == nil {
		t.Error("start of a missing instance: no error")
	}
}
