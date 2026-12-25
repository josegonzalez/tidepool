package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/josegonzalez/tidepool/internal/secrets"
)

// Secret stores (PRD §7.19.2, §7.25.1). A store says where a secret
// backend is and how Tidepool's identity tokens log in to it; it holds
// no credential. Stores are declared in the configuration file or
// managed in the database; the file's win.

// SecretStores are the declared secret stores. In the environment,
// TIDEPOOL_SECRET_STORES holds them as a JSON array.
type SecretStores []secrets.Store

// UnmarshalText reads TIDEPOOL_SECRET_STORES, refusing unknown fields.
func (s *SecretStores) UnmarshalText(text []byte) error {
	var out []secrets.Store
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return fmt.Errorf("must be a JSON array of secret stores: %w", err)
	}
	*s = out
	return nil
}

// Find returns the declared store with the name, without regard to
// case.
func (s SecretStores) Find(name string) (secrets.Store, bool) {
	for _, st := range s {
		if strings.EqualFold(st.Name, name) {
			return st, true
		}
	}
	return secrets.Store{}, false
}

func (s SecretStores) validate(ch *checker) {
	seen := map[string]bool{}
	for i, st := range s {
		key := fmt.Sprintf("secret_stores[%d]", i)
		for _, p := range secrets.CheckStore(st) {
			ch.add(key+"."+p.Field, "%s", p.Msg)
		}
		if seen[strings.ToLower(st.Name)] {
			ch.add(key+".name", "repeats the name %q", st.Name)
		}
		seen[strings.ToLower(st.Name)] = true
	}
}

// validateSecretRefs checks a template's secret refs, and that each
// home file's secret names one of them.
func validateSecretRefs(ch *checker, p string, s TemplateSettings) {
	for _, pr := range secrets.CheckRefs(s.SecretRefs, DangerousEnv) {
		key := p + "secret_refs"
		if pr.Index >= 0 {
			key = fmt.Sprintf("%s[%d].%s", key, pr.Index, pr.Field)
		}
		ch.add(key, "%s", pr.Msg)
	}
	for i, f := range s.HomeFiles {
		if f.Secret == "" {
			continue
		}
		if _, ok := secrets.Find(s.SecretRefs, f.Secret); !ok {
			ch.add(fmt.Sprintf("%shome_files[%d].secret", p, i), "must name one of the template's secret_refs; got %q", f.Secret)
		}
	}
}
