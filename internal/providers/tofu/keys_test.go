package tofu

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

func TestLoadStateKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "keys", "tofu-state.key")
	k := base64.StdEncoding.EncodeToString(testKey())

	got, err := LoadStateKey(config.OpenTofu{StateKey: config.Secret(k), StateKeyFile: path, StateEncryption: true}, dir, true)
	if err != nil || string(got) != string(testKey()) {
		t.Errorf("from the environment = %q, %v", got, err)
	}
	if _, err := LoadStateKey(config.OpenTofu{StateKey: "short"}, dir, false); err == nil || !strings.Contains(err.Error(), "TIDEPOOL_TOFU_STATE_KEY") {
		t.Errorf("bad key: %v", err)
	}
	// Off and missing: no key, and none made.
	if got, err := LoadStateKey(config.OpenTofu{StateKeyFile: path}, dir, false); got != nil || err != nil {
		t.Errorf("off = %q, %v", got, err)
	}
	// Missing while states are encrypted: refused, whether on or off.
	for _, on := range []bool{true, false} {
		if _, err := LoadStateKey(config.OpenTofu{StateKeyFile: path, StateEncryption: on}, dir, true); err == nil ||
			!strings.Contains(err.Error(), "is missing") {
			t.Errorf("missing (on %v): %v", on, err)
		}
	}
	// On: made, 0600, then read back; off afterwards still reads it.
	// Without state_key_file, it is in the data directory's keys.
	made, err := LoadStateKey(config.OpenTofu{StateEncryption: true}, dir, false)
	if err != nil || len(made) != 32 {
		t.Fatalf("made = %q, %v", made, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("key file = %v, %v", fi, err)
	}
	again, err := LoadStateKey(config.OpenTofu{StateKeyFile: path}, "/elsewhere", true)
	if err != nil || string(again) != string(made) {
		t.Errorf("read back = %q, %v", again, err)
	}
}

func TestEncryptionConfig(t *testing.T) {
	t.Parallel()
	if EncryptionConfig(nil, true, false) != "" {
		t.Error("a config without a key")
	}
	parse := func(s string) map[string]any {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	on := parse(EncryptionConfig(testKey(), true, false))
	if fmt.Sprint(on["state"]) != "map[enforced:true method:method.aes_gcm.tidepool]" || on["plan"] == nil {
		t.Errorf("on = %v", on)
	}
	if strings.Contains(fmt.Sprint(on["method"]), "unencrypted") {
		t.Errorf("on allows unencrypted: %v", on)
	}
	migrate := parse(EncryptionConfig(testKey(), true, true))
	if fmt.Sprint(migrate["state"]) != "map[fallback:map[method:method.unencrypted.migrate] method:method.aes_gcm.tidepool]" {
		t.Errorf("migrate = %v", migrate)
	}
	off := parse(EncryptionConfig(testKey(), false, false))
	if fmt.Sprint(off["state"]) != "map[fallback:map[method:method.aes_gcm.tidepool] method:method.unencrypted.migrate]" {
		t.Errorf("off = %v", off)
	}
	kp := fmt.Sprint(on["key_provider"])
	if !strings.Contains(kp, base64.StdEncoding.EncodeToString(testKey())) || !strings.Contains(kp, "iterations:200000") {
		t.Errorf("key provider = %s", kp)
	}
}

func TestSeal(t *testing.T) {
	t.Parallel()
	sealed := seal(testKey(), "a", []byte("secret"))
	if strings.Contains(string(sealed), "secret") {
		t.Fatal("not sealed")
	}
	if got, err := unseal(testKey(), "a", sealed); err != nil || string(got) != "secret" {
		t.Errorf("unseal = %q, %v", got, err)
	}
	for name, tc := range map[string]struct {
		key  []byte
		ad   string
		data []byte
	}{
		"another resource": {testKey(), "b", sealed},
		"no key":           {nil, "a", sealed},
		"not base64":       {testKey(), "a", []byte("v1:%%%")},
		"short":            {testKey(), "a", []byte("v1:AAAA")},
	} {
		if _, err := unseal(tc.key, tc.ad, tc.data); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if got := seal(nil, "a", []byte("plain")); string(got) != "plain" {
		t.Errorf("without a key = %q", got)
	}
	if got, err := unseal(nil, "a", []byte(`{"x":1}`)); err != nil || string(got) != `{"x":1}` {
		t.Errorf("plain = %q, %v", got, err)
	}
	if _, err := decodeRecord(nil, "a", []byte("not json")); err == nil {
		t.Error("an invalid record: no error")
	}
}

func TestHasEncryptedState(t *testing.T) {
	t.Parallel()
	st := storetest.New(t)
	ctx := context.Background()
	insertKind := func(key, kind, state string) {
		t.Helper()
		if _, err := st.DB().Exec(`INSERT INTO provider_state (resource_key, kind, state, updated_at) VALUES (?, ?, ?, 0)`,
			key, kind, []byte(state)); err != nil {
			t.Fatal(err)
		}
	}
	insert := func(key, state string) { t.Helper(); insertKind(key, StateKindTofu, state) }
	// Only encrypted_data at the top counts: not a value or a nested key
	// that names it, and not something that isn't a JSON object.
	insert("a", `{"version":4,"resources":[{"name":"encrypted_data","x":{"encrypted_data":1}}]}`)
	insert("n", `not json`)
	insertKind("i", StateKindInputs, `{"vars":{}}`)
	if _, err := st.DB().Exec(`INSERT INTO provider_state (resource_key, kind, updated_at) VALUES ('none', 'tofu', 0)`); err != nil {
		t.Fatal(err)
	}
	if plain, err := stateIsPlain(ctx, st, "none"); plain || err != nil {
		t.Errorf("stateIsPlain(no state) = %v, %v", plain, err)
	}
	if plain, err := stateIsPlain(ctx, st, "missing"); plain || err != nil {
		t.Errorf("stateIsPlain(missing) = %v, %v", plain, err)
	}
	if enc, err := HasEncryptedState(ctx, st); enc || err != nil {
		t.Errorf("plain = %v, %v", enc, err)
	}
	if plain, err := stateIsPlain(ctx, st, "a"); !plain || err != nil {
		t.Errorf("stateIsPlain = %v, %v", plain, err)
	}
	insert("b", `{"encrypted_data":"x","encryption_version":"v0"}`)
	if enc, err := HasEncryptedState(ctx, st); !enc || err != nil {
		t.Errorf("encrypted = %v, %v", enc, err)
	}
	if plain, err := stateIsPlain(ctx, st, "b"); plain || err != nil {
		t.Errorf("stateIsPlain(encrypted) = %v, %v", plain, err)
	}

	// Inputs sealed with a key derived from the state key need it too.
	other := storetest.New(t)
	if _, err := other.DB().Exec(`INSERT INTO provider_state (resource_key, kind, state, updated_at) VALUES ('p/vm:1', ?, ?, 0)`,
		StateKindInputs, []byte("v1:sealed")); err != nil {
		t.Fatal(err)
	}
	if enc, err := HasEncryptedState(ctx, other); !enc || err != nil {
		t.Errorf("sealed inputs = %v, %v", enc, err)
	}
	if _, err := other.DB().Exec(`ALTER TABLE provider_state RENAME TO gone`); err != nil {
		t.Fatal(err)
	}
	if _, err := HasEncryptedState(ctx, other); err == nil {
		t.Error("no table: no error")
	}
}
