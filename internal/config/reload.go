package config

import (
	"reflect"
	"sync"
	"sync/atomic"
)

// Reload (PRD §7.25.2). Everything reloads on SIGHUP or
// POST /api/admin/reload except the fields tagged restart:"true": the
// listen addresses, the data directory, the mosh UDP port range and
// keys.kms (a block tagged restart covers every field under it). A
// reload applies the fields that may change and keeps the running value
// of the others, reporting them as needing a restart.

// ReloadResult says what a reload did, by dotted key path. A field the
// file can't set is named by its environment variable.
type ReloadResult struct {
	// Applied lists the keys whose new values are now in effect.
	Applied []string
	// NeedsRestart lists the keys that changed but keep their running
	// value until Tidepool restarts.
	NeedsRestart []string
	// Warnings are problems in the new configuration that didn't stop
	// it, such as a declared permission set naming a template that
	// doesn't exist. The configuration package itself reports none;
	// whoever acts on a reload adds them.
	Warnings []string
}

// Manager holds the configuration in effect and reloads it from the same
// file and environment it was first loaded from. Current is safe to call
// from any goroutine.
type Manager struct {
	path    string
	lookup  LookupEnv
	found   bool // the file existed at the first load
	mu      sync.Mutex
	current atomic.Pointer[Config]
}

// NewManager loads the configuration from path and lookup (see LoadWith)
// and returns a Manager holding it.
func NewManager(path string, lookup LookupEnv) (*Manager, error) {
	c, found, err := load(path, lookup, false)
	if err != nil {
		return nil, err
	}
	m := &Manager{path: path, lookup: lookup, found: found}
	m.current.Store(c)
	return m, nil
}

// Current returns the configuration in effect. Callers must not change
// it; read it again after a reload for new values.
func (m *Manager) Current() *Config { return m.current.Load() }

// Reload loads the configuration again. When it is invalid, or the file
// that existed at the first load is gone, the error is returned and the
// configuration in effect is kept whole. Otherwise the reloadable changes
// take effect and the result names them, and those that need a restart.
func (m *Manager) Reload() (ReloadResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	next, _, err := load(m.path, m.lookup, m.found)
	if err != nil {
		return ReloadResult{}, err
	}
	var res ReloadResult
	merge(reflect.ValueOf(m.current.Load()).Elem(), reflect.ValueOf(next).Elem(), "", false, &res)
	m.current.Store(next)
	return res, nil
}

// merge compares cur and next field by field, recording each change in
// res and putting cur's value back into next for fields that need a
// restart. restart is true under a block tagged restart:"true".
func merge(cur, next reflect.Value, path string, restart bool, res *ReloadResult) {
	t := cur.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		p := ""
		if name := yamlName(f); name != "" {
			p = joinPath(path, name)
		} else if alias := f.Tag.Get("env"); alias != "" {
			p = EnvPrefix + alias
		} else {
			// Derived from other fields, which are compared themselves.
			continue
		}
		cv, nv := cur.Field(i), next.Field(i)
		fieldRestart := restart || f.Tag.Get("restart") == "true"
		if f.Type.Kind() == reflect.Struct && !isText(f.Type) {
			merge(cv, nv, p, fieldRestart, res)
			continue
		}
		if reflect.DeepEqual(cv.Interface(), nv.Interface()) ||
			(cv.Kind() == reflect.Slice && cv.Len() == 0 && nv.Len() == 0) {
			continue
		}
		if fieldRestart {
			nv.Set(cv)
			res.NeedsRestart = append(res.NeedsRestart, p)
			continue
		}
		res.Applied = append(res.Applied, p)
	}
}
