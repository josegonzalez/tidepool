package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/permissions"
)

// PermissionSet is a permission set declared in the configuration file
// (§7.26.4). It is read-only in the API and the CLI, and wins over a
// database set of the same name (§7.25.1).
type PermissionSet struct {
	Name        string                  `yaml:"name" json:"name"`
	Description string                  `yaml:"description" json:"description,omitempty"`
	Permissions permissions.Permissions `yaml:"permissions" json:"permissions"`
}

// PermissionSets are the declared permission sets. In the environment,
// TIDEPOOL_PERMISSION_SETS holds them as a JSON array.
type PermissionSets []PermissionSet

// UnmarshalText reads the JSON array of TIDEPOOL_PERMISSION_SETS,
// refusing unknown fields. The file's YAML list is decoded as a list.
func (p *PermissionSets) UnmarshalText(text []byte) error {
	var out []PermissionSet
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return fmt.Errorf("must be a JSON array of permission sets: %w", err)
	}
	*p = out
	return nil
}

// Find returns the declared set called name, matched without regard to
// case as set names are.
func (p PermissionSets) Find(name string) (PermissionSet, bool) {
	for _, s := range p {
		if strings.EqualFold(s.Name, name) {
			return s, true
		}
	}
	return PermissionSet{}, false
}

func (p PermissionSets) validate(ch *checker) {
	seen := map[string]bool{}
	for i, s := range p {
		key := fmt.Sprintf("permission_sets[%d]", i)
		if !permissions.ValidSetName(s.Name) {
			ch.add(key+".name", "must be 1-64 letters, digits, spaces and . _ -, starting with a letter or digit and not ending with a space")
		}
		if seen[strings.ToLower(s.Name)] {
			ch.add(key+".name", "repeats the name %q", s.Name)
		}
		seen[strings.ToLower(s.Name)] = true
		if utf8.RuneCountInString(s.Description) > 256 || !utf8.ValidString(s.Description) {
			ch.add(key+".description", "must be at most 256 characters")
		}
		if err := s.Permissions.Validate(); err != nil {
			ch.add(key+".permissions", "%s", err.Error())
		}
	}
}
