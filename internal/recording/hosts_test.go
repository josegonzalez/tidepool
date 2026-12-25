package recording

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/pki"
)

type fakeHostSettings map[string]string

func (f fakeHostSettings) Settings(_ context.Context, id string) (config.HostProfileSettings, error) {
	p, ok := f[id]
	if !ok {
		return config.HostProfileSettings{}, errors.New("problems")
	}
	s := config.HostProfileSettings{RecordingRetention: config.RetentionTimes{Local: config.Duration(time.Hour)}}
	s.Recording = p
	return s, nil
}

func TestLookupByKind(t *testing.T) {
	t.Parallel()
	servers := func(context.Context, gateway.Target) (TargetInfo, error) { return TargetInfo{OwnerID: "o"}, nil }
	lookup := LookupByKind(servers, fakeHostSettings{"off": "off", "output": "output", "all": "output_input", "new": "video"})
	if ti, err := lookup(t.Context(), gateway.Target{Agent: pki.Identity{Kind: pki.KindVM, ID: "v"}}); err != nil || ti.OwnerID != "o" {
		t.Errorf("a server's = %+v, %v", ti, err)
	}
	for id, want := range map[string]string{"off": PolicyOff, "output": PolicyOutput, "all": PolicyOutputInput, "new": PolicyOutputInput} {
		ti, err := lookup(t.Context(), gateway.Target{Agent: pki.Identity{Kind: pki.KindHost, ID: id}})
		if err != nil || ti.Policy != want || ti.OwnerID != "" || ti.Retention.Local != time.Hour {
			t.Errorf("%s = %+v, %v", id, ti, err)
		}
	}
	if _, err := lookup(t.Context(), gateway.Target{Agent: pki.Identity{Kind: pki.KindHost, ID: "broken"}}); err == nil {
		t.Error("a profile with problems records nothing instead of refusing")
	}
}
