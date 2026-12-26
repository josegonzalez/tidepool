package recording

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/pki"
)

type fakeHostSettings map[string]string

func (f fakeHostSettings) SessionSettings(_ context.Context, userID, id, login string) (config.HostProfileSettings, bool, error) {
	p, ok := f[userID+"/"+login+"+"+id]
	if !ok {
		return config.HostProfileSettings{}, false, errors.New("problems")
	}
	s := config.HostProfileSettings{RecordingRetention: config.RetentionTimes{Local: config.Duration(time.Hour)}}
	s.Recording = p
	return s, id == "all", nil
}

func TestLookupByKind(t *testing.T) {
	t.Parallel()
	servers := func(context.Context, gateway.Target) (TargetInfo, error) { return TargetInfo{OwnerID: "o"}, nil }
	lookup := LookupByKind(servers, fakeHostSettings{"u/root+off": "off", "u/root+output": "output", "u/root+all": "output_input", "u/root+new": "video"})
	of := func(kind, id string) gateway.TapInfo {
		return gateway.TapInfo{User: auth.User{ID: "u"}, Target: gateway.Target{Agent: pki.Identity{Kind: kind, ID: id}, Login: "root"}}
	}
	if ti, err := lookup(t.Context(), of(pki.KindVM, "v")); err != nil || ti.OwnerID != "o" {
		t.Errorf("a server's = %+v, %v", ti, err)
	}
	for id, want := range map[string]string{"off": PolicyOff, "output": PolicyOutput, "all": PolicyOutputInput, "new": PolicyOutputInput} {
		ti, err := lookup(t.Context(), of(pki.KindHost, id))
		if err != nil || ti.Policy != want || ti.AllInput != (id == "all") || ti.OwnerID != "" || ti.Retention.Local != time.Hour {
			t.Errorf("%s = %+v, %v", id, ti, err)
		}
	}
	if _, err := lookup(t.Context(), of(pki.KindHost, "broken")); err == nil {
		t.Error("a profile with problems records nothing instead of refusing")
	}
}
