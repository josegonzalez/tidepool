package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/secrets"
)

// Templates (PRD §7.2, §7.28). A template version stores only the fields
// an admin set, as a TemplateSpec. The template in effect, its
// TemplateSettings, is the global defaults block (and the template-only
// fields' own defaults) with the spec applied on top, field by field;
// lists replace lists. It is worked out whenever it is read, so a change
// to the defaults block reaches every template without a new version.
// A server keeps the settings it was created with (§7.25.2).

// TemplateSettings is everything a template sets: the fields only a
// template has, and every key of the defaults block, inline.
type TemplateSettings struct {
	Description string `yaml:"description"`
	// Provider names the provider that creates the template's servers
	// (§7.3).
	Provider string `yaml:"provider"`
	Image    string `yaml:"image"`
	// Size is the provider's instance size, such as s-4vcpu-8gb.
	Size string `yaml:"size"`
	// Arch is amd64 or arm64.
	Arch string `yaml:"arch"`
	// Regions are the regions a server may use; the first is the
	// default.
	Regions []string `yaml:"regions"`
	// ProviderOptions are choices the provider defines and checks
	// itself, such as a Docker runtime (§7.3.5); they reach it as
	// template.provider_options in the request (§7.3.1).
	ProviderOptions ProviderOptions `yaml:"provider_options"`
	// AgentInstall is prebaked or cloud_init (§7.4.3).
	AgentInstall string `yaml:"agent_install"`
	// SetupScript runs as root on every new server (§7.20.2).
	SetupScript string `yaml:"setup_script"`
	// HomeNetwork is how a network home is mounted (§7.9.6).
	HomeNetwork HomeNetwork `yaml:"home_network"`
	HomeSeed    HomeSeed    `yaml:"home_seed"`
	DataSeed    DataSeed    `yaml:"data_seed"`
	// HomeFiles are the template's home files, which seed new homes in
	// files mode (§7.9.2.1), before the user's own.
	HomeFiles []homeseed.File `yaml:"home_files"`
	// SecretRefs are the template's secret refs (§7.19.2): where the
	// secrets its servers get are, never their values.
	SecretRefs []secrets.Ref `yaml:"secret_refs"`
	// Secrets is how the servers' secrets are kept up to date (§7.19.2).
	Secrets       TemplateSecrets `yaml:"secrets"`
	Devcontainers bool            `yaml:"devcontainers"`
	// Sudo gives the server's owner passwordless sudo (§7.9.2); true
	// unless the template turns it off.
	Sudo bool `yaml:"sudo"`
	// Sharing lets the template's servers be shared (§7.17.1); true
	// unless the template turns it off, and then the grants its servers
	// already have give nothing.
	Sharing bool            `yaml:"sharing"`
	Connect TemplateConnect `yaml:"connect"`
	// RecordingRetention is how long the template's recordings are
	// kept (§7.16); each value it doesn't set is the global one of
	// retention.recordings.
	RecordingRetention RetentionTimes `yaml:"recording_retention"`

	TemplateDefaults `yaml:",inline"`
}

// TemplateSecrets is how a template's running servers get changed secrets
// (§7.19.2).
type TemplateSecrets struct {
	// RefreshInterval is how often each fetches its secrets again, from
	// MinSecretsRefresh to MaxSecretsRefresh; 0, the default, is never.
	RefreshInterval Duration `yaml:"refresh_interval"`
}

// The shortest and the longest secrets.refresh_interval.
const (
	MinSecretsRefresh = 15 * time.Minute
	MaxSecretsRefresh = 7 * 24 * time.Hour
)

// ProviderOptions maps an option's name to its value. Names follow the
// rule of environment variable names, and values are plain text.
type ProviderOptions map[string]string

// Lines writes the options one name=value per line, sorted by name, as
// the template editor shows them.
func (o ProviderOptions) Lines() string {
	lines := make([]string, 0, len(o))
	for _, k := range slices.Sorted(maps.Keys(o)) {
		lines = append(lines, k+"="+o[k])
	}
	return strings.Join(lines, "\n")
}

// HomeSeed is how a new home gets its contents (§7.9.2.1).
type HomeSeed struct {
	// Mode is files or volume.
	Mode string `yaml:"mode"`
	// Snapshot is the admin's seed snapshot, for volume.
	Snapshot string `yaml:"snapshot"`
	// UserSnapshots lets users seed from their own home snapshots, for
	// volume.
	UserSnapshots bool `yaml:"user_snapshots"`
}

// HomeNetwork is how a network home is mounted (§7.9.6): the scripts
// the agent runs as root to mount the owner's home and to unmount it,
// and what a server gets when the mount script keeps failing.
type HomeNetwork struct {
	MountScript   string `yaml:"mount_script"`
	UnmountScript string `yaml:"unmount_script"`
	// Unreachable is fail, which fails the bootstrap, or local, which
	// gives the server a temporary home on its own disk.
	Unreachable string `yaml:"unreachable"`
	// Credentials name the owner's home credentials the scripts need
	// (§7.9.6.1), such as keytab: an admin sets each user's values, and
	// the agent gets them only on that user's servers.
	Credentials []string `yaml:"credentials"`
}

// MaxHomeCredentials is how many home credentials a template may name.
const MaxHomeCredentials = 8

// MaxHomeCredentialBytes bounds the bytes of a user's values of the
// credentials one template names, so the plan that carries them fits
// what the agent reads.
const MaxHomeCredentialBytes = 256 << 10

// HomeCredentialNameRE is a home credential's name: lowercase letters,
// digits and underscores, starting with a letter, at most 32 long.
var HomeCredentialNameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// DataSeed is where a new data volume's contents come from (§7.29).
type DataSeed struct {
	// Snapshot is the id of an admin's snapshot every new data volume is
	// restored from; empty for an empty volume. It is Tidepool's id, never
	// the provider's: the provider's id comes from the snapshot's row.
	Snapshot string `yaml:"snapshot"`
}

// snapshotIDRE is a Tidepool snapshot id's shape: 26 of a-z and 2-7.
var snapshotIDRE = regexp.MustCompile(`^[a-z2-7]{26}$`)

// ValidSnapshotID reports whether id is shaped like a Tidepool snapshot
// id.
func ValidSnapshotID(id string) bool { return snapshotIDRE.MatchString(id) }

// TemplateConnect overrides what connecting to a stopped server does
// (§7.1.3).
type TemplateConnect struct {
	OnStopped string `yaml:"on_stopped"`
}

// RetentionTimes are a template's or host profile's recording
// retention (§7.16): when a recording is archived after its session
// ended, and when its local and archived copies are deleted.
type RetentionTimes struct {
	ArchiveAfter Duration `yaml:"archive_after"`
	Local        Duration `yaml:"local"`
	Archive      Duration `yaml:"archive"`
}

// RetentionTimes returns the global recording retention, which a
// template or host profile inherits for each value it doesn't set.
func (r RecordingRetention) RetentionTimes() RetentionTimes {
	return RetentionTimes{ArchiveAfter: r.ArchiveAfter, Local: r.Local, Archive: r.Archive}
}

func (r RetentionTimes) validate(ch *checker, p string) {
	ch.retention(p+"archive_after", r.ArchiveAfter)
	ch.retention(p+"local", r.Local)
	ch.retention(p+"archive", r.Archive)
}

// RecordingFloorProblems lists the values of r below
// retention.recordings.floor, each starting with prefix and its key
// (such as recording_retention.local). Only the keys set reports true
// for are checked: a value inherited from retention.recordings is the
// global one, which the floor doesn't refuse (§7.16). Host profiles
// (§7.35.2) are to check theirs with it too.
func (c *Config) RecordingFloorProblems(prefix string, r RetentionTimes, set func(key string) bool) []string {
	ch := &checker{}
	f := c.Retention.Recordings.Floor
	for _, v := range []struct {
		key        string
		got, floor Duration
	}{{"local", r.Local, f.Local}, {"archive", r.Archive, f.Archive}} {
		if v.floor > 0 && set(v.key) && v.got < v.floor {
			ch.add(prefix+v.key, "must be at least retention.recordings.floor.%s (%s); got %s", v.key,
				FormatDuration(v.floor.Std()), FormatDuration(v.got.Std()))
		}
	}
	return ch.problems
}

// PolicyKeys are the top-level template keys that are policy (§7.28):
// publishing can apply them to running servers, while every other field
// waits for a recreate.
var PolicyKeys = []string{
	"idle_timeout", "max_lifetime", "idle_action", "lifetime_action", "warnings", "activity_signals",
	"agent_load", "pause", "extend", "sessions", "recording", "previews", "agent", "connect",
}

// IsPolicyKey reports whether the dotted key is a policy field.
func IsPolicyKey(key string) bool {
	top, _, _ := strings.Cut(key, ".")
	top, _, _ = strings.Cut(top, "[")
	return slices.Contains(PolicyKeys, top)
}

// Limits on a template.
const (
	MaxTemplateDescription = 256
	MaxTemplateRegions     = 100
	MaxSetupScript         = 64 << 10
	MaxProviderOptions     = 32
	maxTemplateText        = 256
)

// TemplateSpec is the fields a template version sets: a JSON object keyed
// like TemplateSettings, holding only the fields that override the
// defaults. Its text is canonical: keys sorted, no HTML escaping, and no
// nulls or empty objects, which mean "inherit".
type TemplateSpec string

// EmptyTemplateSpec sets nothing: every field inherits.
const EmptyTemplateSpec TemplateSpec = "{}"

// ParseTemplateSpec reads a spec from JSON. It checks the shape (an
// object) but not the keys or values; ResolveTemplate does.
func ParseTemplateSpec(data []byte) (TemplateSpec, error) {
	m, err := parseObject(data)
	if err != nil {
		return "", err
	}
	return specFromMap(m)
}

// SpecFromMap returns the spec holding the fields in m, as decoded from
// JSON or YAML.
func SpecFromMap(m map[string]any) (TemplateSpec, error) {
	// A round trip through JSON turns YAML's values into JSON's.
	b, err := json.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("must hold plain values: %w", err)
	}
	return ParseTemplateSpec(b)
}

func specFromMap(m map[string]any) (TemplateSpec, error) {
	pruned, _ := prune(m).(map[string]any)
	text, err := canonicalJSON(reflect.TypeFor[TemplateSettings](), pruned)
	return TemplateSpec(text), err
}

// parseObject reads one JSON object, its numbers as json.Number.
func parseObject(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, errors.New("must be a JSON object")
	}
	if dec.More() {
		return nil, errors.New("must be one JSON object")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("must be a JSON object")
	}
	return m, nil
}

// canonicalJSON is the canonical text of a spec of the settings type t
// holding the fields in m, already pruned: values in their canonical
// form, keys sorted and no HTML escaping. On an error the text is empty,
// which is no spec: one that sets nothing is "{}".
func canonicalJSON(t reflect.Type, m map[string]any) (string, error) {
	if len(m) == 0 {
		return "{}", nil
	}
	canonicalSpec(t, m, "")
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return "", fmt.Errorf("must hold plain values: %w", err)
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

// prune drops nulls and objects left empty, so they inherit.
func prune(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}
	out := map[string]any{}
	for k, e := range m {
		if e = prune(e); e != nil {
			out[k] = e
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Map returns the spec's fields, with numbers as json.Number.
func (s TemplateSpec) Map() map[string]any {
	dec := json.NewDecoder(strings.NewReader(string(s)))
	dec.UseNumber()
	m := map[string]any{}
	_ = dec.Decode(&m)
	return m
}

// Keys returns the dotted keys of the fields the spec sets, sorted; a
// list, and a map such as provider_options, is one key.
func (s TemplateSpec) Keys() []string {
	var out []string
	leafKeys(reflect.TypeFor[TemplateSettings](), "", s.Map(), &out)
	sort.Strings(out)
	return out
}

// leafKeys adds the keys of m, the fields of the struct type t, to out.
// A key t doesn't have is followed down as if it were a struct.
func leafKeys(t reflect.Type, prefix string, m map[string]any, out *[]string) {
	fields := specFields(t)
	for k, v := range m {
		sub, isObject := v.(map[string]any)
		f, known := fields[k]
		switch {
		case isObject && !known:
			leafKeys(reflect.TypeFor[struct{}](), prefix+k+".", sub, out)
		case isObject && f.Type.Kind() == reflect.Struct:
			leafKeys(f.Type, prefix+k+".", sub, out)
		default:
			*out = append(*out, prefix+k)
		}
	}
}

// TemplateBase is the template every spec is applied to: the defaults
// block, arch amd64, cloud-init agent install, files home seeding, sudo
// for the owner and connect.on_stopped's global value.
func (c *Config) TemplateBase() TemplateSettings {
	d := c.Defaults
	// The settings must not share lists with the configuration in
	// effect, which other goroutines read.
	d.Warnings = slices.Clone(d.Warnings)
	d.ActivitySignals = slices.Clone(d.ActivitySignals)
	d.AgentLoad.Processes = slices.Clone(d.AgentLoad.Processes)
	d.Home.Excludes = slices.Clone(d.Home.Excludes)
	return TemplateSettings{
		Arch:               "amd64",
		Regions:            []string{},
		ProviderOptions:    ProviderOptions{},
		AgentInstall:       "cloud_init",
		HomeNetwork:        HomeNetwork{Unreachable: "fail", Credentials: []string{}},
		HomeSeed:           HomeSeed{Mode: "files"},
		HomeFiles:          []homeseed.File{},
		SecretRefs:         []secrets.Ref{},
		Sudo:               true,
		Sharing:            true,
		Connect:            TemplateConnect{OnStopped: c.Connect.OnStopped},
		RecordingRetention: c.Retention.Recordings.RetentionTimes(),
		TemplateDefaults:   d,
	}
}

// ResolveTemplate applies spec to the template base and validates the
// result. The error is a *ValidationError whose problems start with the
// template key they are about. A recording retention value the spec sets
// below retention.recordings.floor is a problem here, and not when the
// configuration is read, so a declared template that sets one is listed
// with the problem instead of stopping startup (§7.16).
func (c *Config) ResolveTemplate(spec TemplateSpec) (TemplateSettings, error) {
	ch := &checker{}
	s := c.resolveTemplate(spec, "", ch)
	const p = "recording_retention."
	keys := spec.Keys()
	ch.problems = append(ch.problems, c.RecordingFloorProblems(p, s.RecordingRetention, func(k string) bool {
		// A value that didn't parse is reported already.
		return slices.Contains(keys, p+k) && !slices.ContainsFunc(ch.problems, func(pr string) bool {
			return strings.HasPrefix(pr, p+k+":")
		})
	})...)
	if len(ch.problems) > 0 {
		return s, &ValidationError{Problems: ch.problems}
	}
	return s, nil
}

func (c *Config) resolveTemplate(spec TemplateSpec, prefix string, ch *checker) TemplateSettings {
	s := c.TemplateBase()
	before := len(ch.problems)
	applySpec(reflect.ValueOf(&s).Elem(), spec.Map(), prefix, ch)
	if len(ch.problems) == before {
		s.validate(ch, prefix)
	}
	return s
}

// specFields maps a struct's YAML keys to its fields, through inline
// fields.
func specFields(t reflect.Type) map[string]reflect.StructField {
	out := map[string]reflect.StructField{}
	for i := range t.NumField() {
		f := t.Field(i)
		if _, opts, _ := strings.Cut(f.Tag.Get("yaml"), ","); opts == "inline" {
			for k, sub := range specFields(f.Type) {
				sub.Index = append([]int{i}, sub.Index...)
				out[k] = sub
			}
			continue
		}
		if name := yamlName(f); name != "" {
			out[name] = f
		}
	}
	return out
}

// applySpec sets v's fields from m, recording a problem for each key that
// isn't a field and each value of the wrong kind.
func applySpec(v reflect.Value, m map[string]any, prefix string, ch *checker) {
	fields := specFields(v.Type())
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		f, ok := fields[k]
		if !ok {
			noun := ch.noun
			if noun == "" {
				noun = "template field"
			}
			ch.add(prefix+k, "is not a %s", noun)
			continue
		}
		setSpecValue(v.FieldByIndex(f.Index), m[k], prefix+k, ch)
	}
}

func setSpecValue(fv reflect.Value, val any, key string, ch *checker) {
	t := fv.Type()
	switch {
	case isText(t):
		s, ok := val.(string)
		if !ok {
			ch.add(key, "must be text")
			return
		}
		if err := fv.Addr().Interface().(interface{ UnmarshalText([]byte) error }).UnmarshalText([]byte(s)); err != nil {
			ch.add(key, "%s", err.Error())
		}
	case t.Kind() == reflect.Struct:
		m, ok := val.(map[string]any)
		if !ok {
			ch.add(key, "must be an object")
			return
		}
		applySpec(fv, m, key+".", ch)
	case t.Kind() == reflect.String:
		s, ok := val.(string)
		if !ok {
			ch.add(key, "must be text")
			return
		}
		fv.SetString(s)
	case t.Kind() == reflect.Bool:
		b, ok := val.(bool)
		if !ok {
			ch.add(key, "must be true or false")
			return
		}
		fv.SetBool(b)
	case t.Kind() == reflect.Int:
		n, ok := val.(json.Number)
		i, err := n.Int64()
		if !ok || err != nil || int64(int(i)) != i {
			ch.add(key, "must be a whole number")
			return
		}
		fv.SetInt(i)
	case t.Kind() == reflect.Map:
		m, ok := val.(map[string]any)
		if !ok {
			ch.add(key, "must be an object of names and text values")
			return
		}
		out := reflect.MakeMapWithSize(t, len(m))
		for _, k := range slices.Sorted(maps.Keys(m)) {
			s, ok := m[k].(string)
			if !ok {
				ch.add(key+"."+k, "must be text")
				continue
			}
			out.SetMapIndex(reflect.ValueOf(k), reflect.ValueOf(s))
		}
		fv.Set(out)
	case t.Kind() == reflect.Slice:
		list, ok := val.([]any)
		if !ok {
			ch.add(key, "must be a list")
			return
		}
		out := reflect.MakeSlice(t, len(list), len(list))
		for i, e := range list {
			setSpecValue(out.Index(i), e, fmt.Sprintf("%s[%d]", key, i), ch)
		}
		fv.Set(out)
	default:
		// Every field kind of TemplateSettings is handled above; the
		// tests apply a spec to every field.
		panic(fmt.Sprintf("config: template field %s has an unsupported kind %s", key, t.Kind()))
	}
}

var (
	regionRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	providerRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// plainText reports whether s is valid UTF-8 of at most max characters
// without control characters.
func plainText(s string, maxLen int) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= maxLen &&
		!strings.ContainsFunc(s, unicode.IsControl)
}

func (s TemplateSettings) validate(ch *checker, p string) {
	if !plainText(s.Description, MaxTemplateDescription) {
		ch.add(p+"description", "must be at most %d characters without control characters", MaxTemplateDescription)
	}
	switch {
	case s.Provider == "":
		ch.add(p+"provider", "must be set")
	case !providerRE.MatchString(s.Provider):
		ch.add(p+"provider", "must be a provider name of 1-64 letters, digits and . _ -")
	}
	// Providers get these as arguments or structured data, never through
	// a shell (§7.28), and still they are kept to an identifier's
	// characters.
	ch.providerIdent(p+"image", s.Image)
	ch.providerIdent(p+"size", s.Size)
	ch.oneOf(p+"arch", s.Arch, "amd64", "arm64")
	if len(s.Regions) > MaxTemplateRegions {
		ch.add(p+"regions", "must have at most %d entries", MaxTemplateRegions)
	}
	for i, r := range s.Regions {
		key := fmt.Sprintf("%sregions[%d]", p, i)
		if !regionRE.MatchString(r) {
			ch.add(key, "must be a region name of 1-64 letters, digits and . _ -")
		}
		if slices.Index(s.Regions, r) < i {
			ch.add(key, "%q is listed twice", r)
		}
	}
	s.ProviderOptions.validate(ch, p+"provider_options")
	ch.oneOf(p+"agent_install", s.AgentInstall, "prebaked", "cloud_init")
	if len(s.SetupScript) > MaxSetupScript || !scriptText(s.SetupScript) {
		ch.add(p+"setup_script", "must be UTF-8 text of at most 64 KiB, without control characters other than tab and line endings")
	}
	s.HomeNetwork.validate(ch, p, s.Home.Mode)
	ch.oneOf(p+"home_seed.mode", s.HomeSeed.Mode, "files", "volume")
	if s.HomeSeed.Snapshot != "" && !ValidSnapshotID(s.HomeSeed.Snapshot) {
		ch.add(p+"home_seed.snapshot", "must be a snapshot's id, 26 of a-z and 2-7, as tidepool snapshots list shows it")
	}
	switch s.HomeSeed.Mode {
	case "volume":
		// Snapshots are tied to a provider and region (§7.9.2.1).
		if s.Home.Mode != "block" {
			ch.add(p+"home_seed.mode", "volume needs home.mode block; got %q", s.Home.Mode)
		}
		if s.HomeSeed.Snapshot == "" && !s.HomeSeed.UserSnapshots {
			ch.add(p+"home_seed.snapshot", "must be set unless home_seed.user_snapshots is true, for volume seeding")
		}
	case "files":
		if s.HomeSeed.Snapshot != "" {
			ch.add(p+"home_seed.snapshot", "applies only to home_seed.mode volume")
		}
		if s.HomeSeed.UserSnapshots {
			ch.add(p+"home_seed.user_snapshots", "applies only to home_seed.mode volume")
		}
	}
	if s.DataSeed.Snapshot != "" && !ValidSnapshotID(s.DataSeed.Snapshot) {
		ch.add(p+"data_seed.snapshot", "must be a snapshot's id, 26 of a-z and 2-7, as tidepool snapshots list shows it")
	}
	if s.HomeSeed.Mode == "volume" && len(s.HomeFiles) > 0 {
		ch.add(p+"home_files", "apply only to home_seed.mode files")
	}
	for _, pr := range homeseed.CheckFiles(s.HomeFiles) {
		key := p + "home_files"
		if pr.Index >= 0 {
			key = fmt.Sprintf("%s[%d].%s", key, pr.Index, pr.Field)
		}
		ch.add(key, "%s", pr.Msg)
	}
	validateSecretRefs(ch, p, s)
	if d := s.Secrets.RefreshInterval.Std(); d != 0 && (d < MinSecretsRefresh || d > MaxSecretsRefresh) {
		ch.add(p+"secrets.refresh_interval", "must be off, or from %s to %s", FormatDuration(MinSecretsRefresh), FormatDuration(MaxSecretsRefresh))
	}
	ch.oneOf(p+"connect.on_stopped", s.Connect.OnStopped, "create", "prompt", "refuse")
	s.RecordingRetention.validate(ch, p+"recording_retention.")
	if s.Pool.Region != "" && !slices.Contains(s.Regions, s.Pool.Region) {
		ch.add(p+"pool.region", "must be one of the template's regions; got %q", s.Pool.Region)
	}
	s.TemplateDefaults.validate(ch, p)
}

// validate checks a network home's settings: a network home needs a
// mount script, and the scripts belong to network homes only.
func (n HomeNetwork) validate(ch *checker, p, mode string) {
	for _, sc := range []struct{ key, v string }{{"mount_script", n.MountScript}, {"unmount_script", n.UnmountScript}} {
		if len(sc.v) > MaxSetupScript || !scriptText(sc.v) {
			ch.add(p+"home_network."+sc.key, "must be UTF-8 text of at most 64 KiB, without control characters other than tab and line endings")
		}
		if sc.v != "" && mode != "network" {
			ch.add(p+"home_network."+sc.key, "applies only to home.mode network; got %q", mode)
		}
	}
	ch.oneOf(p+"home_network.unreachable", n.Unreachable, "fail", "local")
	if mode == "network" && strings.TrimSpace(n.MountScript) == "" {
		ch.add(p+"home_network.mount_script", "must be set for home.mode network")
	}
	if len(n.Credentials) > 0 && mode != "network" {
		ch.add(p+"home_network.credentials", "applies only to home.mode network; got %q", mode)
	}
	if len(n.Credentials) > MaxHomeCredentials {
		ch.add(p+"home_network.credentials", "must have at most %d entries", MaxHomeCredentials)
	}
	for i, c := range n.Credentials {
		key := fmt.Sprintf("%shome_network.credentials[%d]", p, i)
		switch {
		case !HomeCredentialNameRE.MatchString(c):
			ch.add(key, "must be lowercase letters, digits and underscores, starting with a letter, at most 32 long; got %q", c)
		case slices.Index(n.Credentials, c) < i:
			ch.add(key, "%q is named twice", c)
		}
	}
}

// WithHomeFiles returns the spec with its home_files replaced by files,
// or left out (inherited, which is none) when files is empty. Empty
// fields of a file are left out.
func (s TemplateSpec) WithHomeFiles(files []homeseed.File) TemplateSpec {
	if s == "" {
		return s
	}
	m := s.Map()
	delete(m, "home_files")
	if len(files) > 0 {
		list := make([]any, len(files))
		for i, f := range files {
			e := map[string]any{"path": f.Path}
			for k, v := range map[string]string{"mode": f.Mode, "content": f.Content, "secret": f.Secret} {
				if v != "" {
					e[k] = v
				}
			}
			list[i] = e
		}
		m["home_files"] = list
	}
	// The map came from a spec and holds plain values.
	out, _ := SpecFromMap(m)
	return out
}

// WithSecretRefs returns the spec with its secret_refs replaced by
// refs, or left out (inherited, which is none) when refs is empty.
// Empty fields of a ref are left out.
func (s TemplateSpec) WithSecretRefs(refs []secrets.Ref) TemplateSpec {
	if s == "" {
		return s
	}
	m := s.Map()
	delete(m, "secret_refs")
	if len(refs) > 0 {
		list := make([]any, len(refs))
		for i, r := range refs {
			e := map[string]any{"name": r.Name}
			for k, v := range map[string]string{"store": r.Store, "path": r.Path, "key": r.Key, "env": r.Env, "file": r.File,
				"mode": r.Mode} {
				if v != "" {
					e[k] = v
				}
			}
			list[i] = e
		}
		m["secret_refs"] = list
	}
	// The map came from a spec and holds plain values.
	out, _ := SpecFromMap(m)
	return out
}

// SaveProblems lists what keeps valid settings from being saved as a new
// template version, each starting with its key. These rules are checked
// only on saving, not by ResolveTemplate: settings are resolved when
// read, so a version saved before a rule was added still loads and can
// still be used.
func (s TemplateSettings) SaveProblems() []string {
	ch := &checker{}
	// A pause with no duration asks for pause.max, which pause.max_total
	// would always refuse (§7.8).
	if p := s.Pause; p.Allowed && p.Max > p.MaxTotal {
		ch.add("pause.max", "must be at most pause.max_total (%s); got %s",
			FormatDuration(p.MaxTotal.Std()), FormatDuration(p.Max.Std()))
	}
	return ch.problems
}

// validate checks the options' names and values. What they mean is the
// provider's to check.
func (o ProviderOptions) validate(ch *checker, key string) {
	if len(o) > MaxProviderOptions {
		ch.add(key, "must have at most %d options", MaxProviderOptions)
	}
	for _, k := range slices.Sorted(maps.Keys(o)) {
		switch {
		case !envNameRE.MatchString(k):
			ch.add(key+"."+k, "the name must be 1-128 letters, digits and _, not starting with a digit")
		case o[k] == "" || !plainText(o[k], maxTemplateText):
			ch.add(key+"."+k, "must be 1-%d characters without control characters", maxTemplateText)
		case strings.TrimSpace(o[k]) != o[k]:
			// The editor trims each line, so a value it saves must not
			// change when it is saved again.
			ch.add(key+"."+k, "must not start or end with a space")
		}
	}
}

// Values returns the settings as plain maps, lists and scalars keyed by
// YAML name, with durations and sizes written as in the configuration
// file, for JSON.
func (s TemplateSettings) Values() map[string]any {
	return settingsMap(reflect.ValueOf(s))
}

func settingsMap(v reflect.Value) map[string]any {
	t := v.Type()
	out := map[string]any{}
	for i := range t.NumField() {
		f := t.Field(i)
		if _, opts, _ := strings.Cut(f.Tag.Get("yaml"), ","); opts == "inline" {
			for k, e := range settingsMap(v.Field(i)) {
				out[k] = e
			}
			continue
		}
		if name := yamlName(f); name != "" {
			fv := v.Field(i)
			if fv.Kind() == reflect.Struct && !isText(fv.Type()) {
				out[name] = settingsMap(fv)
				continue
			}
			val := yamlKeyed(fv)
			if fv.Kind() == reflect.Map && fv.IsNil() {
				val = reflect.MakeMap(fv.Type()).Interface()
			}
			if fv.Kind() == reflect.Slice && fv.Len() == 0 {
				val = []any{}
			}
			out[name] = val
		}
	}
	return out
}

// FlatValues returns the settings as dotted keys and their values as
// text, lists joined with ", " and provider options one name=value per
// line, for comparing versions and for forms.
func (s TemplateSettings) FlatValues() map[string]string {
	out := map[string]string{}
	flattenValues("", s.Values(), out)
	return out
}

func flattenValues(prefix string, m map[string]any, out map[string]string) {
	for k, v := range m {
		switch e := v.(type) {
		case map[string]any:
			flattenValues(prefix+k+".", e, out)
		case ProviderOptions:
			out[prefix+k] = e.Lines()
		case []any:
			parts := make([]string, len(e))
			for i, p := range e {
				parts[i] = fmt.Sprint(p)
			}
			out[prefix+k] = strings.Join(parts, ", ")
		default:
			out[prefix+k] = fmt.Sprint(e)
		}
	}
}

// ChangedKeys returns the dotted keys whose values differ between a and
// b, sorted.
func ChangedKeys(a, b TemplateSettings) []string {
	fa, fb := a.FlatValues(), b.FlatValues()
	var out []string
	for k, v := range fb {
		if fa[k] != v {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Template is a template declared in the configuration file (§7.25.1):
// a name and the fields it sets, written inline beside the name. It is
// read-only in the API and the CLI, and wins over a database template of
// the same name.
type Template struct {
	Name string `yaml:"name"`
	// Spec is every field but the name.
	Spec TemplateSpec `yaml:"spec"`
}

// UnmarshalYAML reads a declared template: a mapping with a name and the
// template's fields.
func (t *Template) UnmarshalYAML(n *yaml.Node) error {
	var m map[string]any
	if err := n.Decode(&m); err != nil {
		return errors.New("a template must be a mapping with a name and its fields")
	}
	return t.fromMap(m)
}

func (t *Template) fromMap(m map[string]any) error {
	name, ok := m["name"].(string)
	if !ok {
		return errors.New("a template needs a name")
	}
	delete(m, "name")
	spec, err := SpecFromMap(m)
	if err != nil {
		return fmt.Errorf("template %q: %w", name, err)
	}
	*t = Template{Name: name, Spec: spec}
	return nil
}

// Templates are the declared templates. In the environment,
// TIDEPOOL_TEMPLATES holds them as a JSON array of objects, each with a
// name and the template's fields.
type Templates []Template

// UnmarshalText reads TIDEPOOL_TEMPLATES.
func (ts *Templates) UnmarshalText(text []byte) error {
	var list []map[string]any
	if err := json.Unmarshal(text, &list); err != nil {
		return fmt.Errorf("must be a JSON array of templates: %w", err)
	}
	out := make(Templates, len(list))
	for i, m := range list {
		if err := out[i].fromMap(m); err != nil {
			return err
		}
	}
	*ts = out
	return nil
}

// Find returns the declared template called name, matched without regard
// to case as template names are.
func (ts Templates) Find(name string) (Template, bool) {
	for _, t := range ts {
		if strings.EqualFold(t.Name, name) {
			return t, true
		}
	}
	return Template{}, false
}

func (c *Config) validateTemplates(ch *checker) {
	seen := map[string]bool{}
	for i, t := range c.Templates {
		key := fmt.Sprintf("templates[%d]", i)
		if !permissions.ValidTemplateName(t.Name) {
			ch.add(key+".name", "must be 1-64 letters, digits and . _ -, starting with a letter or digit")
		}
		if seen[strings.ToLower(t.Name)] {
			ch.add(key+".name", "repeats the name %q", t.Name)
		}
		seen[strings.ToLower(t.Name)] = true
		c.resolveTemplate(t.Spec, key+".", ch)
	}
}
