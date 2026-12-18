package tofu

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/store"
)

// States are encrypted by OpenTofu itself (§7.33.1), with its aes_gcm
// method, before they reach the backend, under a key kept outside the
// database: TIDEPOOL_TOFU_STATE_KEY, or the file opentofu.state_key_file
// (/data/keys/tofu-state.key), made on first start. The key reaches
// OpenTofu as the passphrase of its pbkdf2 key provider, in TF_ENCRYPTION,
// so every save gets a key of its own (OpenTofu's guidance against AES-GCM
// key saturation), and never through a file or an argument.

// HasEncryptedState reports whether something stored needs the state
// key: an OpenTofu state it encrypted, or a module's inputs sealed with a
// key derived from it.
func HasEncryptedState(ctx context.Context, st *store.Store) (bool, error) {
	var n int
	if err := st.DB().QueryRowContext(ctx, `SELECT count(*) FROM provider_state WHERE kind = ? AND state IS NOT NULL
		AND substr(CAST(state AS TEXT), 1, ?) = ?`, StateKindInputs, len(sealPrefix), sealPrefix).Scan(&n); err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	rows, err := st.DB().QueryContext(ctx, `SELECT state FROM provider_state WHERE kind = ? AND state IS NOT NULL`, StateKindTofu)
	if err != nil {
		return false, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var state []byte
		if err := rows.Scan(&state); err != nil {
			return false, err
		}
		if encryptedState(state) {
			return true, nil
		}
	}
	return false, rows.Err()
}

// encryptedState reports whether a state is one OpenTofu encrypted: a
// JSON object with encrypted_data at its top.
func encryptedState(state []byte) bool {
	var top map[string]json.RawMessage
	if json.Unmarshal(state, &top) != nil {
		return false
	}
	_, ok := top["encrypted_data"]
	return ok
}

// LoadStateKey returns the state encryption key of the configuration:
// TIDEPOOL_TOFU_STATE_KEY when set, or else the key file
// (opentofu.state_key_file, or <data_dir>/keys/tofu-state.key), made when
// state encryption is on and it is missing. With encryption off, a key
// file that exists is still read, so states encrypted before can be
// read and saved unencrypted; nil means there is no key. The server
// refuses to start, rather than make a new key, when the file is
// missing but stored states are encrypted.
func LoadStateKey(o config.OpenTofu, dataDir string, encrypted bool) ([]byte, error) {
	if o.StateKey != "" {
		key, err := providers.DecodeKey(o.StateKey.Reveal())
		if err != nil {
			return nil, fmt.Errorf("tofu: TIDEPOOL_TOFU_STATE_KEY %w", err)
		}
		return key, nil
	}
	return providers.LoadKey(providers.KeyFile{Path: o.StateKeyPath(dataDir), Name: "OpenTofu state key", SharedDir: o.StateKeyFile != "",
		Missing: "stored OpenTofu states are encrypted with it. Restore the file from a backup of /data/keys; " +
			"without it the states can't be read"}, encrypted, o.StateEncryption)
}

// pbkdf2Iterations is the least OpenTofu allows: the passphrase is a
// random 32-byte key, which more iterations wouldn't strengthen, and
// every state read and write derives a key.
const pbkdf2Iterations = 200000

// EncryptionConfig returns TF_ENCRYPTION, the contents of OpenTofu's
// encryption block as JSON, or "" when there is no key. With encrypt,
// states and plans are encrypted and an unencrypted one is refused
// (enforced), except that with migrate, for a state saved before
// encryption was turned on, the unencrypted state is read, to be saved
// encrypted (OpenTofu can't enforce encryption and read unencrypted
// states at once). Without encrypt, states are saved unencrypted and
// encrypted ones are still read.
func EncryptionConfig(key []byte, encrypt, migrate bool) string {
	if key == nil {
		return ""
	}
	aesGCM, plain := "method.aes_gcm.tidepool", "method.unencrypted.migrate"
	methods := map[string]any{"aes_gcm": map[string]any{"tidepool": map[string]any{"keys": "key_provider.pbkdf2.tidepool"}}}
	var target map[string]any
	switch {
	case encrypt && !migrate:
		target = map[string]any{"method": aesGCM, "enforced": true}
	case encrypt:
		target = map[string]any{"method": aesGCM, "fallback": map[string]any{"method": plain}}
	default:
		target = map[string]any{"method": plain, "fallback": map[string]any{"method": aesGCM}}
	}
	if !encrypt || migrate {
		methods["unencrypted"] = map[string]any{"migrate": map[string]any{}}
	}
	b, _ := json.Marshal(map[string]any{
		"key_provider": map[string]any{"pbkdf2": map[string]any{"tidepool": map[string]any{
			"passphrase": base64.StdEncoding.EncodeToString(key), "iterations": pbkdf2Iterations}}},
		"method": methods,
		"state":  target,
		"plan":   target,
	})
	return string(b)
}

// stateIsPlain reports whether the resource has a state saved
// unencrypted.
func stateIsPlain(ctx context.Context, st *store.Store, key string) (bool, error) {
	var state []byte
	err := st.ReadDB().QueryRowContext(ctx, `SELECT state FROM provider_state WHERE resource_key = ? AND kind = ?`,
		key, StateKindTofu).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && state == nil) {
		return false, nil
	}
	return err == nil && !encryptedState(state), err
}

// The record of a resource's last inputs (inputs.go) is sealed with a key
// derived from the state key, with the state's key as associated data,
// when there is a state key.

const sealPrefix = "v1:"

func recordKey(key []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("tidepool tofu inputs"))
	return m.Sum(nil)
}

func gcmFor(key []byte) cipher.AEAD {
	block, _ := aes.NewCipher(recordKey(key))
	gcm, _ := cipher.NewGCM(block)
	return gcm
}

// seal seals plain for the state key ad; without a key it is stored as
// it is.
func seal(key []byte, ad string, plain []byte) []byte {
	if key == nil {
		return plain
	}
	gcm := gcmFor(key)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	return []byte(sealPrefix + base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, plain, []byte(ad))))
}

var errSealed = errors.New("tofu: a stored record can't be opened with the state key; was the key replaced?")

// unseal opens what seal sealed.
func unseal(key []byte, ad string, data []byte) ([]byte, error) {
	rest, sealed := strings.CutPrefix(string(data), sealPrefix)
	if !sealed {
		return data, nil
	}
	if key == nil {
		return nil, errSealed
	}
	b, err := base64.StdEncoding.DecodeString(rest)
	gcm := gcmFor(key)
	if err != nil || len(b) < gcm.NonceSize() {
		return nil, errSealed
	}
	plain, err := gcm.Open(nil, b[:gcm.NonceSize()], b[gcm.NonceSize():], []byte(ad))
	if err != nil {
		return nil, errSealed
	}
	return plain, nil
}
