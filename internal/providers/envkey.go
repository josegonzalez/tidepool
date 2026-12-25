package providers

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/josegonzalez/tidepool/internal/keys"
)

// The environment values of providers managed in the database are
// secret, and the database is replicated and snapshotted to object
// storage (§7.33.2). They are stored sealed with AES-256-GCM under a key
// kept in a file beside the database rather than in it, with the
// provider's id as associated data so a sealed value can't be moved to
// another provider. The key file must be backed up apart from the
// database (§15.7).

// EnvKeyFile is the key file's name in <data_dir>/keys.
const EnvKeyFile = "provider-env.key"

// EnvKeySize is the key's size in bytes.
const EnvKeySize = 32

// EnvKeyPath returns the key file of a data directory.
func EnvKeyPath(dataDir string) string { return filepath.Join(dataDir, "keys", EnvKeyFile) }

// LoadEnvKey reads the key in path, written as base64 on one line. When
// there is no file, it makes a new key and writes it, readable only by
// the server's user, in a directory only that user can open; but when
// sealed is true, values sealed with the missing key are stored, so it
// refuses rather than leave them unreadable. A key file others can read
// or write is refused.
func LoadEnvKey(path string, sealed bool) ([]byte, error) {
	return LoadKey(KeyFile{Path: path, Name: "environment key",
		Missing: "providers' variables, users' home credentials or secret stores' stored credentials in the database are sealed with it. Restore the file from a " +
			"backup of /data/keys. If it is lost, make a new key with `openssl rand -base64 32`, saved in that file with mode " +
			"0600, and enter each provider's variables, each user's home credentials and each stored credential again"}, sealed, true)
}

// KeyFile is a 32-byte key kept in a file of its own under
// <data_dir>/keys, written as base64 on one line.
type KeyFile struct {
	Path string
	// Name names the key in errors, such as "environment key".
	Name string
	// Missing says, when the file is missing but needed, what was
	// sealed with it and how to recover.
	Missing string
	// SharedDir is set for a file the operator placed outside
	// <data_dir>/keys, such as a mounted secret: its directory may
	// belong to another user, and a symbolic link to it is followed. The
	// file it leads to is still checked.
	SharedDir bool
}

// LoadKey reads the key file. When there is no file and create is set,
// it makes a new key and writes it, readable only by the server's user,
// in a directory only that user can open, synced so a crash can't lose
// a key something was already sealed with; but when sealed is true,
// something sealed with the missing key is stored, so it refuses rather
// than leave that unreadable. Without the file and without create it
// returns nil. The file is read with keys.ReadFile, and its directory
// checked with keys.CheckDir, unless k.SharedDir: then a symbolic link
// is followed (keys.ReadFileFollow) and the directory isn't checked.
func LoadKey(k KeyFile, sealed, create bool) ([]byte, error) {
	if !k.SharedDir {
		if err := keys.CheckDir(filepath.Dir(k.Path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("providers: reading the %s: %w", k.Name, err)
		}
	}
	read := keys.ReadFile
	if k.SharedDir {
		read = keys.ReadFileFollow
	}
	b, err := read(k.Path)
	if errors.Is(err, fs.ErrNotExist) {
		switch {
		case sealed:
			return nil, fmt.Errorf("providers: the %s %s is missing, and %s", k.Name, k.Path, k.Missing)
		case !create:
			return nil, nil
		}
		return createKey(k)
	}
	if err != nil {
		return nil, fmt.Errorf("providers: reading the %s: %w", k.Name, err)
	}
	key, err := DecodeKey(string(b))
	if err != nil {
		return nil, fmt.Errorf("providers: the %s %s %w", k.Name, k.Path, err)
	}
	return key, nil
}

// DecodeKey reads a key written as base64.
func DecodeKey(s string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(key) != EnvKeySize {
		return nil, fmt.Errorf("must be %d bytes in base64", EnvKeySize)
	}
	return key, nil
}

func createKey(k KeyFile) ([]byte, error) {
	path := k.Path
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("providers: making the keys directory: %w", err)
	}
	key := make([]byte, EnvKeySize)
	_, _ = rand.Read(key)
	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		// Made by another process since it was read.
		return LoadKey(k, false, false)
	}
	if err != nil {
		return nil, fmt.Errorf("providers: writing the %s: %w", k.Name, err)
	}
	// The key is synced, and so is its directory's entry, so a crash
	// can't lose a key values were already sealed with.
	_, err = f.WriteString(base64.StdEncoding.EncodeToString(key) + "\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = syncDir(filepath.Dir(path))
	}
	if err != nil {
		_ = os.Remove(path)
		return nil, fmt.Errorf("providers: writing the %s: %w", k.Name, err)
	}
	return key, nil
}

// syncDir flushes a directory's entries to disk.
func syncDir(dir string) error {
	d, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// sealPrefix starts a sealed environment: the format's version.
const sealPrefix = "v1:"

// errEnvKey means a provider's environment doesn't open with the key in
// effect: it was sealed with another key, or changed.
var errEnvKey = errors.New("its environment can't be opened with the environment key; was the key file replaced?")

// newGCM returns AES-256-GCM with key, whose size New checks.
func newGCM(key []byte) cipher.AEAD {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	return gcm
}

// sealEnv seals a provider's environment for the providers table. An
// empty one is stored empty, so a database whose providers set no
// variables doesn't need the key.
func sealEnv(key []byte, id string, env map[string]string) string {
	if len(env) == 0 {
		return ""
	}
	plain, _ := json.Marshal(env)
	return Seal(key, id, plain)
}

// openEnv opens what sealEnv sealed for the provider with the id.
func openEnv(key []byte, id, sealed string) (map[string]string, error) {
	if sealed == "" {
		return map[string]string{}, nil
	}
	plain, err := Open(key, id, sealed)
	if err != nil {
		return nil, errEnvKey
	}
	// What opens was sealed by sealEnv, so it is a JSON object.
	env := map[string]string{}
	_ = json.Unmarshal(plain, &env)
	return env, nil
}

// ErrSealed means a sealed value doesn't open with the key: it was
// sealed with another key or for other associated data, or changed.
var ErrSealed = errors.New("providers: the value can't be opened with the environment key")

// Seal seals plain with AES-256-GCM under the environment key, with ad
// as associated data, so the value can't be moved to another row: the
// format the providers table's env column uses, also used for users'
// home credentials (§7.9.6.1).
func Seal(key []byte, ad string, plain []byte) string {
	gcm := newGCM(key)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	return sealPrefix + base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, plain, []byte(ad)))
}

// Open opens what Seal sealed with ad, or answers ErrSealed.
func Open(key []byte, ad, sealed string) ([]byte, error) {
	rest, ok := strings.CutPrefix(sealed, sealPrefix)
	if !ok {
		return nil, ErrSealed
	}
	b, err := base64.StdEncoding.DecodeString(rest)
	gcm := newGCM(key)
	if err != nil || len(b) < gcm.NonceSize() {
		return nil, ErrSealed
	}
	plain, err := gcm.Open(nil, b[:gcm.NonceSize()], b[gcm.NonceSize():], []byte(ad))
	if err != nil {
		return nil, ErrSealed
	}
	return plain, nil
}
