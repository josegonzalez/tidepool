package tofu

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/providers"
)

// A failed create of a volume made nothing when its apply never started, or
// left nothing in the state.
func TestUntouched(t *testing.T) {
	t.Parallel()
	const (
		made  = `{"resources":[{"mode":"data","instances":[{}]},{"mode":"managed","instances":[{}]}]}`
		empty = `{"resources":[]}`
	)
	for name, tc := range map[string]struct {
		behavior, state string
		unstored        bool
		want            bool
	}{
		"init":                    {"fail-init", made, false, true},
		"plan":                    {"fail-plan", made, false, true},
		"an empty state":          {"fail", empty, false, true},
		"read and refused":        {"fail", `{"resources":[{"mode":"data","instances":[{}]},{"mode":"managed","instances":[]}]}`, false, true},
		"made":                    {"fail", made, false, false},
		"no state stored":         {"fail", empty, true, false},
		"its last not stored":     {"fail-store", empty, false, false},
		"a state without a list":  {"fail", `{}`, false, false},
		"a state that isn't one":  {"fail", "nope", false, false},
		"a blank state":           {"fail", "\n", false, false},
		"a state that can't read": {"fail", "-", false, false},
		"killed":                  {"killed", empty, false, false},
		"the outputs":             {"fail-output", empty, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			vars := map[string]string{"FAKE_STATE": tc.state}
			if tc.unstored {
				vars["FAKE_UNSTORED"] = "1"
			}
			f := fake(t, nil, tc.behavior, vars)
			_, err := f.r.Call(t.Context(), volReq(providers.ModeVolumeCreate, "volume:1"))
			if pe, ok := errors.AsType[*providers.Error](err); !ok || pe.MadeNothing() != tc.want {
				t.Errorf("made nothing = %v, want %v: %v", !tc.want, tc.want, err)
			}
		})
	}
	t.Run("a state the database refuses", func(t *testing.T) {
		t.Parallel()
		f := fake(t, nil, "fail", map[string]string{"FAKE_STATE": empty})
		if _, err := f.st.DB().Exec(`CREATE TRIGGER lose BEFORE INSERT ON provider_state WHEN NEW.kind = 'tofu'
			BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
			t.Fatal(err)
		}
		if pe := mustFail(t, f.r, volReq(providers.ModeVolumeCreate, "volume:1"), providers.KindExit); pe.MadeNothing() {
			t.Error("a state that wasn't stored says that nothing was made")
		}
	})
	t.Run("an older state", func(t *testing.T) {
		t.Parallel()
		f := fake(t, nil, "fail", map[string]string{"FAKE_STATE": empty, "FAKE_UNSTORED": "1"})
		if _, err := f.st.DB().Exec(`INSERT INTO provider_state (resource_key, kind, state, updated_at) VALUES ('pid/volume:1', 'tofu',
			'{"encrypted_data":"x"}', '2027-01-01')`); err != nil {
			t.Fatal(err)
		}
		if pe := mustFail(t, f.r, volReq(providers.ModeVolumeCreate, "volume:1"), providers.KindExit); pe.MadeNothing() {
			t.Error("an older state says that nothing was made")
		}
	})
	t.Run("stopped", func(t *testing.T) {
		t.Parallel()
		p, ready := readiness(t)
		f := fake(t, nil, "hang", map[string]string{"FAKE_READY": p, "FAKE_STATE": empty})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := f.r.Call(ctx, volReq(providers.ModeVolumeCreate, "volume:1"))
			done <- err
		}()
		ready()
		cancel()
		select {
		case err := <-done:
			if pe, ok := errors.AsType[*providers.Error](err); !ok || pe.Kind != providers.KindCancelled || pe.MadeNothing() {
				t.Errorf("err = %v", err)
			}
		case <-clock.New().After(30 * time.Second):
			t.Fatal("the cancelled call didn't end")
		}
	})
}

// The inputs are stored before anything runs, and again once the apply
// worked. Only the first failure is sure to have made nothing.
func TestUntouchedInputs(t *testing.T) {
	t.Parallel()
	for event, want := range map[string]bool{"INSERT": true, "UPDATE": false} {
		t.Run(event, func(t *testing.T) {
			t.Parallel()
			f := fake(t, nil, "ok", map[string]string{"FAKE_OUTPUTS": volumeOutputs})
			if _, err := f.st.DB().Exec(`CREATE TRIGGER lose BEFORE ` + event + ` ON provider_state WHEN NEW.kind = 'tofu-inputs'
				BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
				t.Fatal(err)
			}
			_, err := f.r.Call(t.Context(), volReq(providers.ModeVolumeCreate, "volume:1"))
			pe, ok := errors.AsType[*providers.Error](err)
			if err == nil || !strings.Contains(err.Error(), "disk full") || (ok && pe.MadeNothing()) != want {
				t.Errorf("made nothing isn't %v: %v", want, err)
			}
			if _, err := os.Stat(filepath.Join(f.dir, "calls")); errors.Is(err, os.ErrNotExist) != want {
				t.Errorf("whether OpenTofu ran: %v", err)
			}
		})
	}
}

// TestUntouchedWithTofu is TestUntouched with what the real OpenTofu leaves
// in its state.
func TestUntouchedWithTofu(t *testing.T) {
	t.Parallel()
	bin := tofuBinary(t)
	const head = "variable \"tidepool_region\" {\n  type = string\n}\n\noutput \"volume_id\" {\n  value = \"v\"\n}\n\n"
	refuses := func(condition string) string {
		return "  lifecycle {\n    precondition {\n      condition     = " + condition + "\n      error_message = \"over the quota\"\n    }\n  }\n"
	}
	first, second := "resource \"terraform_data\" \"first\" {\n", "resource \"terraform_data\" \"second\" {\n"
	for name, tc := range map[string]struct {
		module string
		lose   bool
		want   bool
	}{
		"refused by the plan":  {first + refuses(`var.tidepool_region == "x"`) + "}\n", false, true},
		"refused by the apply": {first + refuses(`var.tidepool_region == timestamp()`) + "}\n", false, true},
		"made in part":         {first + "}\n\n" + second + refuses(`terraform_data.first.id == "x"`) + "}\n", false, false},
		"made, not stored":     {first + "}\n", true, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.CopyFS(dir, os.DirFS(testModule(t))); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(dir, "volume", "main.tf"), head+tc.module)
			e := newEnv(t, bin, testKey(), true)
			if tc.lose {
				if _, err := e.st.DB().Exec(`CREATE TRIGGER lose BEFORE UPDATE ON provider_state WHEN NEW.kind = 'tofu' AND NEW.state IS NOT NULL
					BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
					t.Fatal(err)
				}
			}
			tries := 1
			if tc.want {
				// A second try says the same, though OpenTofu stores
				// only a state that changed.
				tries = 2
			}
			for range tries {
				_, err := e.runner(dir).Call(t.Context(), volReq(providers.ModeVolumeCreate, "volume:1"))
				if err == nil {
					t.Fatal("the create worked")
				}
				pe, ok := errors.AsType[*providers.Error](err)
				if !ok || pe.Kind != providers.KindExit || pe.MadeNothing() != tc.want {
					t.Errorf("made nothing isn't %v: %s", tc.want, describe(err))
				}
			}
		})
	}
}
