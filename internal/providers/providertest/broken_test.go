package providertest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers"
)

// recorder is a tb that records failures; Fatal stops the check with a
// panic that check recovers.
type recorder struct {
	failures []string
}

type fatal struct{}

func (r *recorder) Helper() {}
func (r *recorder) Errorf(format string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}
func (r *recorder) Fatalf(format string, args ...any) {
	r.Errorf(format, args...)
	panic(fatal{})
}
func (r *recorder) Fatal(args ...any) { r.Fatalf("%s", fmt.Sprint(args...)) }

// check runs a suite check and returns its failures.
func check(fn func(tb, providers.Provider), p providers.Provider) (failures []string) {
	r := &recorder{}
	defer func() {
		if v := recover(); v != nil {
			if _, ok := v.(fatal); !ok {
				panic(v)
			}
		}
		failures = r.failures
	}()
	fn(r, p)
	return r.failures
}

// broken wraps a Fake, changing the answers of some modes.
type broken struct {
	Fake
	answer func(req providers.Request, resp providers.Response, err error) (providers.Response, error)
}

func (b *broken) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	resp, err := b.Fake.Call(ctx, req)
	return b.answer(req, resp, err)
}

func with(mode providers.Mode, result string, err error) *broken {
	return &broken{answer: func(req providers.Request, resp providers.Response, e error) (providers.Response, error) {
		if req.Mode != mode {
			return resp, e
		}
		if err != nil {
			return providers.Response{}, err
		}
		resp.Result = json.RawMessage(result)
		return resp, nil
	}}
}

func TestSuiteCatchesBrokenProviders(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		check func(tb, providers.Provider)
		p     providers.Provider
	}{
		{"create fails", lifecycle, with(providers.ModeCreate, "", errors.New("no"))},
		{"create without an id", lifecycle, with(providers.ModeCreate, `{}`, nil)},
		{"create result of the wrong type", lifecycle, with(providers.ModeCreate, `{"instance_id":1}`, nil)},
		{"status stays running", lifecycle, with(providers.ModeStatus, `{"state":"running"}`, nil)},
		{"status of the wrong type", lifecycle, with(providers.ModeStatus, `{"state":2}`, nil)},
		{"list misses the instance", lifecycle, with(providers.ModeList, `{"instances":[]}`, nil)},
		{"list drops labels", lifecycle, with(providers.ModeList, `{"instances":[{"instance_id":"i-1","state":"running","labels":{}}]}`, nil)},
		{"list of the wrong type", lifecycle, with(providers.ModeList, `{"instances":[{"instance_id":"i-1","state":"running","labels":1}]}`, nil)},
		{"a mode fails", otherModes, with(providers.ModeRegions, "", errors.New("no"))},
		{"cancel ignored", cancelled, &broken{answer: func(providers.Request, providers.Response, error) (providers.Response, error) {
			return providers.Response{}, nil
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if failures := check(tc.check, tc.p); len(failures) == 0 {
				t.Error("the suite passed a broken provider")
			}
		})
	}
	// A working provider passes each check.
	for _, fn := range []func(tb, providers.Provider){lifecycle, otherModes, cancelled} {
		if failures := check(fn, &Fake{}); len(failures) > 0 {
			t.Errorf("failures = %v", failures)
		}
	}
}

func TestCheckRethrowsOtherPanics(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() != "boom" {
			t.Error("the panic was swallowed")
		}
	}()
	check(func(tb, providers.Provider) { panic("boom") }, &Fake{})
}

func TestFakeListFiltersByLabels(t *testing.T) {
	t.Parallel()
	f := &Fake{}
	ctx := context.Background()
	for _, env := range []string{"a", "b"} {
		if _, err := f.Call(ctx, providers.Request{Mode: providers.ModeCreate, Labels: map[string]string{"env": env}}); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := f.Call(ctx, providers.Request{Mode: providers.ModeList, Labels: map[string]string{"env": "b"}})
	if err != nil {
		t.Fatal(err)
	}
	var list providers.ListResult
	if err := resp.Decode(&list); err != nil || len(list.Instances) != 1 || list.Instances[0].InstanceID != "i-2" {
		t.Errorf("list = %+v, %v", list, err)
	}
}
