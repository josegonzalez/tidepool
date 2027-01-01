package config

import (
	"fmt"
	"reflect"
	"slices"
	"sort"
)

// MaxHostProfileDescription is the longest a host profile's description
// may be.
const MaxHostProfileDescription = 256

// HostSessions holds a host profile's session limits (§7.11.6,
// §7.35.2).
type HostSessions struct {
	MaxDuration Duration `yaml:"max_duration"`
	// IdleDisconnect is 0 ("off") when idle sessions are kept.
	IdleDisconnect Duration `yaml:"idle_disconnect"`
}

// HostJobs holds whether jobs may run on a profile's hosts, and for how
// long (§7.31, §7.35.2).
type HostJobs struct {
	Allowed    bool     `yaml:"allowed"`
	MaxRuntime Duration `yaml:"max_runtime"`
}

// HostProfileSettings is a host profile in effect (§7.35.2):
// host_defaults with the fields its spec sets applied. Relay selectors
// (§7.35.12) and injected credentials (§7.19.5) join it with their
// features.
type HostProfileSettings struct {
	Description        string         `yaml:"description"`
	Sessions           HostSessions   `yaml:"sessions"`
	Previews           Previews       `yaml:"previews"`
	RecordingRetention RetentionTimes `yaml:"recording_retention"`
	Jobs               HostJobs       `yaml:"jobs"`
	HostDefaults       `yaml:",inline"`
}

// HostProfileSpec is the fields a host profile version sets: a JSON
// object keyed like HostProfileSettings, holding only the fields that
// override host_defaults, in canonical text as TemplateSpec is.
type HostProfileSpec string

// EmptyHostProfileSpec sets nothing: every field inherits.
const EmptyHostProfileSpec HostProfileSpec = "{}"

// hostProfileType is the settings type host profile specs are keyed by.
var hostProfileType = reflect.TypeFor[HostProfileSettings]()

// ParseHostProfileSpec reads a spec from JSON. It checks the shape (an
// object) but not the keys or values; ResolveHostProfile does. A key
// that is no field stays in the spec whatever its value, null included,
// so ResolveHostProfile reports it.
func ParseHostProfileSpec(data []byte) (HostProfileSpec, error) {
	m, err := parseObject(data)
	if err != nil {
		return "", err
	}
	text, err := canonicalJSON(hostProfileType, pruneFields(hostProfileType, m))
	return HostProfileSpec(text), err
}

// pruneFields drops the nulls and empty objects of the settings type t's
// fields in m, so they inherit, and keeps every key t doesn't have.
func pruneFields(t reflect.Type, m map[string]any) map[string]any {
	fields := specFields(t)
	out := map[string]any{}
	for k, v := range m {
		f, known := fields[k]
		if !known {
			out[k] = v
			continue
		}
		if sub, ok := v.(map[string]any); ok && f.Type.Kind() == reflect.Struct && !isText(f.Type) {
			if sub = pruneFields(f.Type, sub); len(sub) > 0 {
				out[k] = sub
			}
			continue
		}
		if v = prune(v); v != nil {
			out[k] = v
		}
	}
	return out
}

// Map returns the spec's fields, with numbers as json.Number.
func (s HostProfileSpec) Map() map[string]any { return TemplateSpec(s).Map() }

// Keys returns the dotted keys of the fields the spec sets, sorted; a
// list is one key.
func (s HostProfileSpec) Keys() []string {
	var out []string
	leafKeys(hostProfileType, "", s.Map(), &out)
	sort.Strings(out)
	return out
}

// UnknownKeys returns the dotted keys in the spec that are no host profile
// field, sorted: another version of Tidepool may have set them.
func (s HostProfileSpec) UnknownKeys() []string {
	return unknownKeys(hostProfileType, s.Map(), true)
}

// UnknownKeys returns the dotted keys in the spec that are no template
// field, sorted; one in a list names the entry, as home_files[0].owner. A
// group with a value of another kind is known, and a problem of its own.
func (s TemplateSpec) UnknownKeys() []string {
	return unknownKeys(reflect.TypeFor[TemplateSettings](), s.Map(), false)
}

// unknownKeys lists the keys of m that the settings type t doesn't have, and
// with badGroups the groups whose value is no object too.
func unknownKeys(t reflect.Type, m map[string]any, badGroups bool) []string {
	var out []string
	addUnknown(t, "", m, badGroups, &out)
	sort.Strings(out)
	return out
}

func addUnknown(t reflect.Type, prefix string, m map[string]any, badGroups bool, out *[]string) {
	fields := specFields(t)
	for k, v := range m {
		f, known := fields[k]
		group := known && f.Type.Kind() == reflect.Struct && !isText(f.Type)
		sub, isObject := v.(map[string]any)
		list, _ := v.([]any)
		switch {
		case group && isObject:
			addUnknown(f.Type, prefix+k+".", sub, badGroups, out)
		case group && badGroups || !known:
			*out = append(*out, prefix+k)
		case f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.Struct && !isText(f.Type.Elem()):
			for i, e := range list {
				if entry, ok := e.(map[string]any); ok {
					addUnknown(f.Type.Elem(), fmt.Sprintf("%s%s[%d].", prefix, k, i), entry, badGroups, out)
				}
			}
		}
	}
}

// HostProfileBase is what every host profile spec is applied to:
// host_defaults, the session limits and previews of the defaults block,
// retention.recordings' times, and jobs allowed with the defaults
// block's max runtime.
func (c *Config) HostProfileBase() HostProfileSettings {
	h := c.HostDefaults
	// The settings must not share lists with the configuration in
	// effect, which other goroutines read.
	h.Approvers = slices.Clone(h.Approvers)
	d := c.Defaults
	return HostProfileSettings{
		HostDefaults:       h,
		Sessions:           HostSessions{MaxDuration: d.Sessions.MaxDuration, IdleDisconnect: d.Sessions.IdleDisconnect},
		Previews:           d.Previews,
		RecordingRetention: c.Retention.Recordings.RetentionTimes(),
		Jobs:               HostJobs{Allowed: true, MaxRuntime: d.Jobs.MaxRuntime},
	}
}

// ResolveHostProfile applies spec to HostProfileBase and checks the
// result. The error is a *ValidationError listing every problem, each
// starting with its key.
func (c *Config) ResolveHostProfile(spec HostProfileSpec) (HostProfileSettings, error) {
	ch := &checker{noun: "host profile field"}
	s := c.HostProfileBase()
	applySpec(reflect.ValueOf(&s).Elem(), spec.Map(), "", ch)
	if len(ch.problems) == 0 {
		s.validate(ch)
		const p = "recording_retention."
		keys := spec.Keys()
		ch.problems = append(ch.problems, c.RecordingFloorProblems(p, s.RecordingRetention, func(k string) bool {
			return slices.Contains(keys, p+k)
		})...)
	}
	if len(ch.problems) > 0 {
		return s, &ValidationError{Problems: ch.problems}
	}
	return s, nil
}

func (s HostProfileSettings) validate(ch *checker) {
	if !plainText(s.Description, MaxHostProfileDescription) {
		ch.add("description", "must be at most %d characters without control characters", MaxHostProfileDescription)
	}
	s.validateAt(ch, "")
	ch.positive("sessions.max_duration", s.Sessions.MaxDuration)
	ch.oneOf("previews.access", s.Previews.Access, "owner_choice", "private", "public")
	ch.atLeast("previews.rate_limit.rps", s.Previews.RateLimit.RPS, 1)
	ch.atLeast("previews.rate_limit.burst", s.Previews.RateLimit.Burst, 1)
	s.RecordingRetention.validate(ch, "recording_retention.")
	ch.positive("jobs.max_runtime", s.Jobs.MaxRuntime)
}

// Values returns the settings as a map keyed like a spec, for the API
// and the audit log.
func (s HostProfileSettings) Values() map[string]any { return settingsMap(reflect.ValueOf(s)) }

// FlatValues returns the settings as dotted keys and their values as text,
// as TemplateSettings.FlatValues does.
func (s HostProfileSettings) FlatValues() map[string]string {
	out := map[string]string{}
	flattenValues("", s.Values(), out)
	return out
}

// HostProfileFieldKinds maps the dotted key of every host profile field to
// its kind, as TemplateFieldKinds does.
func HostProfileFieldKinds() map[string]string {
	out := map[string]string{}
	fieldKinds("", hostProfileType, out)
	return out
}

// HostProfileSpecFromValues returns the spec setting each dotted key in
// values to its value as a form gives it, as SpecFromValues does.
func HostProfileSpecFromValues(values map[string]string) HostProfileSpec {
	m := mapFromValues(HostProfileFieldKinds(), values)
	text, _ := canonicalJSON(hostProfileType, pruneFields(hostProfileType, m))
	return HostProfileSpec(text)
}

// ChangedHostProfileKeys lists the dotted keys whose values differ
// between two versions of a profile, or that one spec sets and the
// other inherits, sorted.
func ChangedHostProfileKeys(before, after HostProfileSettings, a, b HostProfileSpec) []string {
	fa, fb := before.FlatValues(), after.FlatValues()
	set := map[string]bool{}
	for k, v := range fb {
		if fa[k] != v {
			set[k] = true
		}
	}
	ka, kb := a.Keys(), b.Keys()
	for _, k := range ka {
		if !slices.Contains(kb, k) {
			set[k] = true
		}
	}
	for _, k := range kb {
		if !slices.Contains(ka, k) {
			set[k] = true
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
