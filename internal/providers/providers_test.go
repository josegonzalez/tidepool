package providers_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

func TestRequestTemplateJSON(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		tpl  providers.Template
		want string
	}{
		{providers.Template{Image: "img"}, `{"image":"img"}`},
		{providers.Template{Image: "img", ProviderOptions: map[string]string{"runtime": "runsc", "agent": "mounted"}},
			`{"image":"img","provider_options":{"agent":"mounted","runtime":"runsc"}}`},
	} {
		got, err := json.Marshal(tc.tpl)
		if err != nil || string(got) != tc.want {
			t.Errorf("template = %s, %v; want %s", got, err, tc.want)
		}
	}
}

func TestParseResponse(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, out string
		want      providers.Response
		err       string
	}{
		{name: "empty", out: " \n"},
		{name: "empty object", out: "{}"},
		{name: "result only", out: `{"result":{"a":1}}`, want: providers.Response{Result: json.RawMessage(`{"a":1}`)}},
		{name: "state", out: `{"state":{"k":"v"}}`, want: providers.Response{State: providers.StateChange{Set: true, Value: json.RawMessage(`{"k":"v"}`)}}},
		{name: "null state", out: `{"state":null}`, want: providers.Response{State: providers.StateChange{Set: true}}},
		{name: "cost", out: `{"cost_estimate":{"hourly_cents":1.5,"volume_monthly_cents":{"home":200}}}`,
			want: providers.Response{CostEstimate: &providers.CostEstimate{HourlyCents: 1.5, MonthlyCents: map[string]float64{"home": 200}}}},
		{name: "null cost", out: `{"cost_estimate":null}`},
		{name: "negative cost", out: `{"cost_estimate":{"hourly_cents":-1}}`,
			want: providers.Response{CostProblem: "the hourly rate -1 is not from 0 to 1e+06 cents"}},
		{name: "huge cost", out: `{"cost_estimate":{"hourly_cents":1000001}}`,
			want: providers.Response{CostProblem: "the hourly rate 1.000001e+06 is not from 0 to 1e+06 cents"}},
		{name: "huge volume cost", out: `{"cost_estimate":{"hourly_cents":1,"volume_monthly_cents":{"home":1e12}}}`,
			want: providers.Response{CostProblem: `the monthly rate 1e+12 of volume "home" is not from 0 to 7.3e+08 cents`}},
		{name: "ceiling cost", out: `{"cost_estimate":{"hourly_cents":1e6}}`,
			want: providers.Response{CostEstimate: &providers.CostEstimate{HourlyCents: 1e6}}},
		{name: "overflowing cost", out: `{"cost_estimate":{"hourly_cents":1e400}}`, err: "cost_estimate"},
		{name: "bad cost", out: `{"cost_estimate":{"daily":1}}`, err: "cost_estimate"},
		{name: "unknown key", out: `{"status":1}`, err: `unknown key "status"`},
		{name: "array", out: `[]`, err: "one JSON object"},
		{name: "null", out: `null`, err: "one JSON object"},
		{name: "two", out: `{} {}`, err: "one JSON object"},
		{name: "trailing brace", out: `{"result":{}} }`, err: "one JSON object"},
		{name: "trailing bracket", out: `{}]`, err: "one JSON object"},
		{name: "trailing text", out: `{} ok`, err: "one JSON object"},
		{name: "text", out: `ok`, err: "one JSON object"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := providers.ParseResponse([]byte(tc.out))
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Errorf("err = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			gj, _ := json.Marshal(got)
			wj, _ := json.Marshal(tc.want)
			if string(gj) != string(wj) || got.State.Set != tc.want.State.Set {
				t.Errorf("got %s, want %s", gj, wj)
			}
		})
	}
}

func TestCheckResult(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		mode   providers.Mode
		result string
		ok     bool
	}{
		{providers.ModeCreate, `{"instance_id":"i","addresses":{"public":["1.2.3.4"]}}`, true},
		{providers.ModeCreate, `{}`, false},
		{providers.ModeCreate, `{"id":"i"}`, false},
		{providers.ModeStatus, `{"state":"running"}`, true},
		{providers.ModeStatus, `{"state":"gone"}`, true},
		{providers.ModeStatus, `{"state":"on"}`, false},
		{providers.ModeStatus, `[]`, false},
		{providers.ModeList, `{"instances":[{"instance_id":"i","state":"stopped","labels":{"a":"b"}}]}`, true},
		{providers.ModeList, `{"instances":[{"instance_id":"i"}]}`, false},
		{providers.ModeList, `{"instances":[{"instance_id":"","state":"pending","labels":{}}]}`, true},
		{providers.ModeList, `{"instances":[{"instance_id":"","state":"running","labels":{}}]}`, false},
		{providers.ModeList, `{"instances":{}}`, false},
		{providers.ModeVolumeCreate, `{"volume_id":"v"}`, true},
		{providers.ModeVolumeFromSnapshot, `{}`, false},
		{providers.ModeVolumeCreate, `1`, false},
		{providers.ModeSnapshotCreate, `{"snapshot_id":"s"}`, true},
		{providers.ModeSnapshotCreate, `{"snapshot_id":"s","size_bytes":1024}`, true},
		{providers.ModeSnapshotCreate, `{"snapshot_id":"s","size_bytes":-1}`, false},
		{providers.ModeSnapshotCreate, `{"snapshot_id":"s","size_bytes":"1G"}`, false},
		{providers.ModeSnapshotCreate, `{}`, false},
		{providers.ModeSnapshotCreate, `"s"`, false},
		{providers.ModeRegions, `{"regions":["a"]}`, true},
		{providers.ModeRegions, `{"regions":"a"}`, false},
		{providers.ModeSizes, `{"sizes":["s"]}`, true},
		{providers.ModeModes, `{"modes":["create","volume-detach","modes"]}`, true},
		{providers.ModeModes, `{"modes":["create","create"]}`, true},
		{providers.ModeModes, ``, false},
		{providers.ModeModes, `{}`, false},
		{providers.ModeModes, `{"modes":[]}`, false},
		{providers.ModeModes, `{"modes":["create","volume_detach"]}`, false},
		{providers.ModeModes, `{"modes":"create"}`, false},
		{providers.ModeModes, `["create"]`, false},
		{providers.ModeModes, `{"modes":["create"],"more":1}`, false},
		{providers.ModeStart, ``, true},
		{providers.ModeStart, `{"user_data_delivered":true}`, true},
		{providers.ModeStart, `{"user_data_delivered":"yes"}`, false},
		{providers.ModeStart, `{"delivered":true}`, false},
		{providers.ModeStop, ``, true},
		{providers.ModeStop, `null`, true},
		{providers.ModeStop, `{"extra":1}`, false},
	} {
		err := providers.CheckResult(tc.mode, providers.Response{Result: json.RawMessage(tc.result)})
		if (err == nil) != tc.ok {
			t.Errorf("%s %s: err = %v", tc.mode, tc.result, err)
		}
	}
}

func TestModes(t *testing.T) {
	t.Parallel()
	if len(providers.Modes) != 17 || !providers.ModeVolumeFromSnapshot.Valid() || providers.Mode("shell").Valid() {
		t.Error("modes are wrong")
	}
}

func TestErrorMessages(t *testing.T) {
	t.Parallel()
	base := providers.Error{Provider: "p", Mode: providers.ModeStop}
	for kind, want := range map[providers.Kind]string{
		providers.KindUnsupported: "provider p: stop: the mode isn't supported",
		providers.KindExit:        "provider p: stop: exited with status 3",
		providers.KindTimeout:     "provider p: stop: timed out",
		providers.KindCancelled:   "provider p: stop: cancelled",
		providers.KindStart:       "provider p: stop: fork failed",
	} {
		e := base
		e.Kind, e.ExitCode, e.Err = kind, 3, errors.New("fork failed")
		if got := e.Error(); got != want {
			t.Errorf("%s: %q, want %q", kind, got, want)
		}
		if e.Degrades() != (kind != providers.KindUnsupported && kind != providers.KindCancelled) {
			t.Errorf("%s: Degrades = %v", kind, e.Degrades())
		}
		if !errors.Is(&e, e.Err) {
			t.Errorf("%s: doesn't unwrap", kind)
		}
	}
}

type plainErrProvider struct{}

func (plainErrProvider) Call(context.Context, providers.Request) (providers.Response, error) {
	return providers.Response{}, errors.New("plain")
}

func TestPlainErrorLeavesHealth(t *testing.T) {
	t.Parallel()
	cfg := config.Default()
	cfg.Providers = config.Providers{{Name: "p", Type: config.ProviderTypeScript}}
	svc := providers.New(providers.Options{Store: storetest.New(t), Config: func() *config.Config { return cfg }, DegradeAfter: 1,
		New: func(config.Provider) (providers.Provider, error) { return plainErrProvider{}, nil }})
	if _, err := svc.Call(context.Background(), "p", "", providers.Request{Mode: providers.ModeRegions}); err == nil {
		t.Fatal("no error")
	}
	if svc.Health("p") != providers.HealthHealthy {
		t.Error("an error that isn't the provider's degraded it")
	}
}

func TestCheckEstimate(t *testing.T) {
	t.Parallel()
	if est, problem := providers.CheckEstimate(nil); est != nil || problem != "" {
		t.Errorf("CheckEstimate(nil) = %v, %q", est, problem)
	}
	for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -0.01, providers.MaxHourlyCents + 1} {
		if est, problem := providers.CheckEstimate(&providers.CostEstimate{HourlyCents: v}); est != nil || problem == "" {
			t.Errorf("hourly %v = %v, %q", v, est, problem)
		}
	}
	if est, problem := providers.CheckEstimate(&providers.CostEstimate{MonthlyCents: map[string]float64{"data": math.NaN()}}); est != nil ||
		!strings.Contains(problem, `volume "data"`) {
		t.Errorf("a NaN volume rate = %v, %q", est, problem)
	}
	ok := &providers.CostEstimate{HourlyCents: 0, MonthlyCents: map[string]float64{"home": providers.MaxMonthlyCents}}
	if est, problem := providers.CheckEstimate(ok); est != ok || problem != "" {
		t.Errorf("rates at the bounds = %v, %q", est, problem)
	}
}
