package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/permissions"
)

// Discovery (PRD §7.35.13). A discovery source asks a provider for the
// instances whose tags match its filter and registers them as agentless
// hosts. Sources are declared in the configuration file or managed in
// the database; the file's win.

// DefaultDiscoverySchedule is how often a source runs when its schedule
// isn't set.
const DefaultDiscoverySchedule = "1h"

// Limits on a discovery source's mappings.
const (
	// MaxDiscoveryEntries is the most entries a source's filter, label
	// mapping or relay selector has, as for other label lists.
	MaxDiscoveryEntries = permissions.MaxEntries
	// MaxTagKey and MaxTagValue are the longest instance tag key and
	// value, in characters: AWS's limits, the longest of the clouds'.
	MaxTagKey   = 128
	MaxTagValue = 256
)

// Discovery holds the settings every discovery source shares.
type Discovery struct {
	// GoneGrace is how long a discovered host whose instance a run no
	// longer finds stays before it is deregistered.
	GoneGrace Duration `yaml:"gone_grace"`
}

// DiscoverySource is a discovery source declared in the configuration
// file.
type DiscoverySource struct {
	// Name is 1-64 letters, digits and . _ -, starting with a letter or
	// digit, unique without regard to case.
	Name string `yaml:"name" json:"name"`
	// Provider names the provider whose discover mode lists instances.
	Provider string `yaml:"provider" json:"provider"`
	// Region is the region the provider lists; empty is the provider's
	// own choice.
	Region string `yaml:"region" json:"region"`
	// Filter maps instance tag keys to the value they must have, or "*"
	// for any value.
	Filter map[string]string `yaml:"filter" json:"filter"`
	// Profile names the host profile discovered hosts get.
	Profile string `yaml:"profile" json:"profile"`
	// Labels maps a host label to the instance tag it is taken from.
	Labels map[string]string `yaml:"labels" json:"labels"`
	// Relay is the optional relay selector discovered hosts get.
	Relay map[string]string `yaml:"relay" json:"relay"`
	// Schedule is an interval or a five-field cron expression;
	// DefaultDiscoverySchedule when unset.
	Schedule string `yaml:"schedule" json:"schedule"`
}

// DiscoverySources are the declared discovery sources. In the
// environment, TIDEPOOL_DISCOVERY_SOURCES holds them as a JSON array.
type DiscoverySources []DiscoverySource

// UnmarshalText reads TIDEPOOL_DISCOVERY_SOURCES, refusing unknown
// fields.
func (d *DiscoverySources) UnmarshalText(text []byte) error {
	var out []DiscoverySource
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return fmt.Errorf("must be a JSON array of discovery sources: %w", err)
	}
	*d = out
	return nil
}

// finish fills in the default schedule.
func (d DiscoverySources) finish() {
	for i := range d {
		if d[i].Schedule == "" {
			d[i].Schedule = DefaultDiscoverySchedule
		}
	}
}

// ParseDiscoverySchedule checks a discovery source's schedule: an
// interval above 0 such as 1h or 30m, or a five-field cron expression.
func ParseDiscoverySchedule(s string) error {
	if d, err := ParseDuration(s); err == nil && d > 0 {
		return nil
	}
	if len(strings.Fields(s)) == len(cronFields) {
		return ParseSchedule(s)
	}
	return errors.New("must be an interval above 0, such as 1h, or a cron expression of 5 fields")
}

func (d Discovery) validate(ch *checker) {
	ch.positive("discovery.gone_grace", d.GoneGrace)
}

func (d DiscoverySources) validate(ch *checker) {
	seen := map[string]bool{}
	for i, s := range d {
		key := fmt.Sprintf("discovery_sources[%d]", i)
		if !providerRE.MatchString(s.Name) {
			ch.add(key+".name", "must be 1-64 letters, digits and . _ -, starting with a letter or digit")
		}
		if seen[strings.ToLower(s.Name)] {
			ch.add(key+".name", "repeats the name %q", s.Name)
		}
		seen[strings.ToLower(s.Name)] = true
		if !ValidProviderName(s.Provider) {
			ch.add(key+".provider", "must name a provider: 1-64 letters, digits and . _ -, starting with a letter or digit")
		}
		if s.Region != "" && !providerRE.MatchString(s.Region) {
			ch.add(key+".region", "must be 1-64 letters, digits and . _ -, starting with a letter or digit; got %q", s.Region)
		}
		if !providerRE.MatchString(s.Profile) {
			ch.add(key+".profile", "must name a host profile: 1-64 letters, digits and . _ -, starting with a letter or digit")
		}
		s.validateFilter(ch, key+".filter")
		s.validateLabels(ch, key+".labels")
		if err := permissions.CheckLabels(key+".relay", s.Relay); err != nil {
			var pe *permissions.Error
			if errors.As(err, &pe) {
				ch.add(pe.Field, "%s", pe.Msg)
			}
		}
		if err := ParseDiscoverySchedule(s.Schedule); err != nil {
			ch.add(key+".schedule", "%s", err.Error())
		}
	}
}

// validateFilter checks the tag filter: tag keys, each with a value or
// "*".
func (s DiscoverySource) validateFilter(ch *checker, key string) {
	if len(s.Filter) > MaxDiscoveryEntries {
		ch.add(key, "must have at most %d entries", MaxDiscoveryEntries)
	}
	for _, k := range sortedKeys(s.Filter) {
		if !validTag(k, 1, MaxTagKey) {
			ch.add(key, "tag %q must be 1-%d characters without control characters", k, MaxTagKey)
		}
		if !validTag(s.Filter[k], 0, MaxTagValue) {
			ch.add(key+"."+k, "must be * or at most %d characters without control characters", MaxTagValue)
		}
	}
}

// validateLabels checks the label mapping: host label keys, each taken
// from an instance tag.
func (s DiscoverySource) validateLabels(ch *checker, key string) {
	if len(s.Labels) > MaxDiscoveryEntries {
		ch.add(key, "must have at most %d entries", MaxDiscoveryEntries)
	}
	for _, k := range sortedKeys(s.Labels) {
		if !permissions.ValidLabelKey(k) {
			ch.add(key, "key %q must be 1-63 lowercase letters, digits and . _ / -, starting with a letter or digit", k)
		}
		if !validTag(s.Labels[k], 1, MaxTagKey) {
			ch.add(key+"."+k, "must name an instance tag of 1-%d characters without control characters", MaxTagKey)
		}
	}
}

// validTag reports whether s is valid UTF-8 of lo to hi characters
// without control characters.
func validTag(s string, lo, hi int) bool {
	n := utf8.RuneCountInString(s)
	return utf8.ValidString(s) && n >= lo && n <= hi && strings.IndexFunc(s, unicode.IsControl) < 0
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
