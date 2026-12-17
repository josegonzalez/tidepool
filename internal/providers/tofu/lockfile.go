package tofu

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/store"
)

// OpenTofu only takes a plugin from its cache when the module's
// dependency lock file pins it, and every call starts from a fresh copy
// of the module. A module should ship its .terraform.lock.hcl; for one
// that doesn't, the lock file the first init writes is kept, per
// provider, and copied into later calls, so they use the cache and get
// the same checksums. It is kept with a fingerprint of the module, and a
// module that changes gets a new one. A module fetched from
// module.source has to ship its own: OpenTofu fetches it only into an
// empty folder, and installs its providers as it does. TF_PLUGIN_CACHE_
// MAY_BREAK_DEPENDENCY_LOCK_FILE, which uses the cache without a lock
// file, isn't set: it gives up the checksums.

// LockFile is OpenTofu's dependency lock file.
const LockFile = ".terraform.lock.hcl"

// StateKindLock is the provider_state kind of a provider's kept lock
// file, keyed by providers.StatePrefix of its id.
const StateKindLock = "tofu-lock"

// keptLock is a kept lock file and the module it was made for.
type keptLock struct {
	Module string `json:"module"`
	Lock   string `json:"lock"`
}

// moduleFingerprint hashes the module copy's files, but its lock file:
// their paths and contents.
func moduleFingerprint(dir string) (string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()
	h := sha256.New()
	fsys := root.FS()
	err = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || p == LockFile || p == BackendFile {
			return nil
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "%q %d\n", p, len(b))
		h.Write(b)
		return nil
	})
	return hex.EncodeToString(h.Sum(nil)), err
}

// loadLock returns the provider's kept lock file, or nil.
func loadLock(ctx context.Context, st *store.Store, providerID string) (*keptLock, error) {
	var data []byte
	err := st.ReadDB().QueryRowContext(ctx, `SELECT state FROM provider_state WHERE resource_key = ? AND kind = ?`,
		providers.StatePrefix(providerID), StateKindLock).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && data == nil) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("tofu: reading the kept lock file: %w", err)
	}
	var k keptLock
	if err := json.Unmarshal(data, &k); err != nil {
		// One that can't be read is made again.
		return nil, nil
	}
	return &k, nil
}

// saveLock keeps the provider's lock file.
func saveLock(ctx context.Context, st *store.Store, providerID string, k keptLock, now time.Time) error {
	b, _ := json.Marshal(k)
	_, err := st.DB().ExecContext(ctx, `INSERT INTO provider_state (resource_key, kind, state, updated_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (resource_key, kind) DO UPDATE SET state = excluded.state, updated_at = excluded.updated_at`,
		providers.StatePrefix(providerID), StateKindLock, b, now)
	if err != nil {
		return fmt.Errorf("tofu: keeping the lock file: %w", err)
	}
	return nil
}

// lockFile is a call's handling of the module's lock file.
type lockFile struct {
	shipped     bool
	fingerprint string
	kept        *keptLock
}

// placeLock puts the provider's kept lock file in the module copy dir,
// unless the module ships one or has changed since it was kept.
func placeLock(ctx context.Context, st *store.Store, providerID, dir string) (*lockFile, error) {
	l := &lockFile{}
	if _, err := os.Stat(filepath.Join(dir, LockFile)); err == nil {
		l.shipped = true
		return l, nil
	}
	fp, err := moduleFingerprint(dir)
	if err != nil {
		return nil, fmt.Errorf("tofu: reading the module: %w", err)
	}
	l.fingerprint = fp
	if l.kept, err = loadLock(ctx, st, providerID); err != nil {
		return nil, err
	}
	if l.kept == nil || l.kept.Module != fp {
		l.kept = nil
		return l, nil
	}
	if err := os.WriteFile(filepath.Join(dir, LockFile), []byte(l.kept.Lock), 0o600); err != nil {
		return nil, fmt.Errorf("tofu: placing the kept lock file: %w", err)
	}
	return l, nil
}

// keep keeps the lock file init left in the module copy dir, when the
// module ships none and it differs from the one kept.
func (l *lockFile) keep(ctx context.Context, st *store.Store, providerID, dir string, now time.Time) error {
	if l.shipped {
		return nil
	}
	b, err := os.ReadFile(filepath.Clean(filepath.Join(dir, LockFile)))
	if errors.Is(err, fs.ErrNotExist) {
		// A module without providers has no lock file.
		return nil
	}
	if err != nil {
		return fmt.Errorf("tofu: reading the lock file: %w", err)
	}
	if l.kept != nil && l.kept.Lock == string(b) {
		return nil
	}
	return saveLock(ctx, st, providerID, keptLock{Module: l.fingerprint, Lock: string(b)}, now)
}
