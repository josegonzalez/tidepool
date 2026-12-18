package tofu

import (
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers"
)

// TestFakeStartUserData checks a start's user-data, with its fresh join
// token, replaces the create's in the module's inputs, and that the
// module's user_data_delivered output answers the start (§7.4.5).
func TestFakeStartUserData(t *testing.T) {
	t.Parallel()
	const delivered = `{"instance_id":{"value":"i-1"},"addresses":{"value":{"public":[],"private":[]}},` +
		`"user_data_delivered":{"value":true}}`
	f := fake(t, nil, "ok", map[string]string{"FAKE_OUTPUTS": delivered})
	must(t, f.r, createReq())
	must(t, f.r, req(providers.ModeStop))

	start := req(providers.ModeStart)
	start.UserData = "#cloud-config\nfresh-token-0123456789"
	var res providers.StartResult
	if err := must(t, f.r, start).Decode(&res); err != nil || !res.UserDataDelivered {
		t.Errorf("start = %+v, %v", res, err)
	}
	calls := f.calls(t)
	if apply := calls[len(calls)-2]; apply.Vars["tidepool_user_data"] != start.UserData || apply.Vars["tidepool_power"] != "on" {
		t.Errorf("start vars = %v", apply.Vars)
	}
	// Later calls keep the start's user-data.
	must(t, f.r, req(providers.ModeStop))
	calls = f.calls(t)
	if stop := calls[len(calls)-2]; stop.Vars["tidepool_user_data"] != start.UserData {
		t.Errorf("stop vars = %v", stop.Vars)
	}
	// A start without user-data keeps what the inputs hold.
	if err := must(t, f.r, req(providers.ModeStart)).Decode(&res); err != nil {
		t.Fatal(err)
	}
	calls = f.calls(t)
	if apply := calls[len(calls)-2]; apply.Vars["tidepool_user_data"] != start.UserData {
		t.Errorf("start without user-data vars = %v", apply.Vars)
	}

	// A module without the output can't deliver it, and says nothing.
	plain := fake(t, nil, "ok", nil)
	must(t, plain.r, createReq())
	resp := must(t, plain.r, start)
	if res = (providers.StartResult{}); resp.Decode(&res) != nil || res.UserDataDelivered {
		t.Errorf("start without the output = %+v", res)
	}

	// The output must be a bool.
	bad := fake(t, nil, "ok", map[string]string{"FAKE_OUTPUTS": `{"instance_id":{"value":"i-1"},"user_data_delivered":{"value":"yes"}}`})
	if pe := mustFail(t, bad.r, createReq(), providers.KindResponse); pe.Err.Error() != "the module's user_data_delivered output must be a bool" {
		t.Errorf("err = %v", pe.Err)
	}
}
