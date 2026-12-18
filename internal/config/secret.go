package config

import (
	"encoding"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"reflect"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Secrets are hidden two ways.
//
// Every secret value has the type Secret, which prints, logs, and
// marshals to text, JSON and YAML as "***", however it is reached: a
// Config or any part of it passed to slog, fmt or json.Marshal shows no
// secret. Code that needs the value calls Reveal.
//
// The redacted view (Redacted, Effective and Config's LogValue) also
// applies one rule to every other string: it is hidden unless the field
// holding it, or a field above it, is tagged secret:"false". The tag
// takes:
//
//	false     shown, and so is everything under it
//	true      hidden: a non-empty string becomes "***"
//	url       a URL's user, password, query values and fragment become
//	          "***"; a value that isn't a plain http or https URL is
//	          hidden whole
//
// A field without the tag takes its parent's. A Secret is hidden
// whatever its tag. Numbers, bools and durations are always shown, and an
// empty string stays empty so an unset secret reads as unset.

// RedactedValue replaces a hidden string.
const RedactedValue = "***"

// Secret is a configuration value that must never be shown: a password,
// key or token. Every way of printing or marshaling it gives "***" (or ""
// when it is empty); Reveal returns the value.
type Secret string

// Reveal returns the secret's value.
func (s Secret) Reveal() string { return string(s) }

// redacted is what s shows instead of its value.
func (s Secret) redacted() string {
	if s == "" {
		return ""
	}
	return RedactedValue
}

// String hides the value.
func (s Secret) String() string { return s.redacted() }

// GoString hides the value from %#v.
func (s Secret) GoString() string { return "config.Secret(" + strconv.Quote(s.redacted()) + ")" }

// Format hides the value from every fmt verb.
func (s Secret) Format(f fmt.State, verb rune) {
	out := s.redacted()
	switch {
	case verb == 'q':
		out = strconv.Quote(out)
	case verb == 'v' && f.Flag('#'):
		out = s.GoString()
	}
	_, _ = io.WriteString(f, out)
}

// LogValue hides the value from slog.
func (s Secret) LogValue() slog.Value { return slog.StringValue(s.redacted()) }

// MarshalText hides the value from text, YAML and JSON encoders.
func (s Secret) MarshalText() ([]byte, error) { return []byte(s.redacted()), nil }

// MarshalJSON hides the value from encoding/json.
func (s Secret) MarshalJSON() ([]byte, error) { return json.Marshal(s.redacted()) }

// UnmarshalText reads the value, from YAML or an environment variable.
func (s *Secret) UnmarshalText(text []byte) error {
	*s = Secret(text)
	return nil
}

// UnmarshalYAML reads the value from a single YAML value.
func (s *Secret) UnmarshalYAML(n *yaml.Node) error { return decodeScalar(n, s) }

// BootstrapAdmin is auth.bootstrap_admin: a user name, optionally
// followed by ":" and a password.
type BootstrapAdmin struct {
	Name     string `secret:"false"`
	Password Secret
}

// IsSet reports whether a bootstrap admin is configured.
func (b BootstrapAdmin) IsSet() bool { return b.Name != "" || b.Password != "" }

// UnmarshalText reads "name" or "name:password".
func (b *BootstrapAdmin) UnmarshalText(text []byte) error {
	name, pw, _ := strings.Cut(string(text), ":")
	*b = BootstrapAdmin{Name: name, Password: Secret(pw)}
	return nil
}

// UnmarshalYAML reads the value from a single YAML value.
func (b *BootstrapAdmin) UnmarshalYAML(n *yaml.Node) error { return decodeScalar(n, b) }

// MarshalText writes the name, with the password hidden.
func (b BootstrapAdmin) MarshalText() ([]byte, error) {
	if b.Password == "" {
		return []byte(b.Name), nil
	}
	return []byte(b.Name + ":" + RedactedValue), nil
}

type secretMode int

const (
	modeSecret secretMode = iota
	modePublic
	modeURL
)

var secretType = reflect.TypeFor[Secret]()

// fieldMode is the mode a field's secret tag sets, or parent without one.
// An unknown tag is a programming error, which the tests catch.
func fieldMode(f reflect.StructField, parent secretMode) secretMode {
	tag, ok := f.Tag.Lookup("secret")
	if !ok {
		return parent
	}
	switch tag {
	case "false":
		return modePublic
	case "true":
		return modeSecret
	case "url":
		return modeURL
	}
	panic(fmt.Sprintf("config: field %s: unknown secret tag %q", f.Name, tag))
}

func redactString(s string, mode secretMode) string {
	if s == "" {
		return s
	}
	switch mode {
	case modePublic:
		return s
	case modeURL:
		return RedactURL(s)
	}
	return RedactedValue
}

// RedactURL hides a URL's user and password, its query values (keeping
// their names) and its fragment. Anything but a plain http or https URL
// with a host, and no "@" in its path, is hidden whole: a value without a
// scheme ("key:secret@host"), or one where part of a password was read as
// the host ("https://u:12/ss@host"), can't be told apart from credentials.
func RedactURL(s string) string {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" || u.Host == "" ||
		strings.Contains(u.EscapedPath(), "@") {
		return RedactedValue
	}
	if u.User != nil {
		u.User = url.User(RedactedValue)
	}
	if u.RawQuery != "" {
		q := u.Query()
		for k := range q {
			q[k] = []string{RedactedValue}
		}
		u.RawQuery = q.Encode()
	}
	if u.Fragment != "" {
		u.Fragment = RedactedValue
	}
	// Encode rewrites "*" in the query; keep the placeholder readable.
	return strings.ReplaceAll(u.String(), "%2A%2A%2A", RedactedValue)
}

// redactCopy returns a deep copy of v with mode applied to every string
// in it. It panics on a kind it doesn't know, so nothing is shown that
// the rule did not see; the tests redact every Config field, so a new
// field of such a kind fails them rather than a running server.
func redactCopy(v reflect.Value, mode secretMode) reflect.Value {
	t := v.Type()
	if t == secretType {
		mode = modeSecret
	}
	if t == templateSpecType {
		// A spec is shown, but not its setup script.
		return reflect.ValueOf(v.Interface().(TemplateSpec).Redacted())
	}
	switch v.Kind() {
	case reflect.String:
		out := reflect.New(t).Elem()
		out.SetString(redactString(v.String(), mode))
		return out
	case reflect.Bool, reflect.Int, reflect.Int64, reflect.Float64:
		return v
	case reflect.Slice:
		if v.IsNil() {
			return reflect.Zero(t)
		}
		out := reflect.MakeSlice(t, v.Len(), v.Len())
		for i := range v.Len() {
			out.Index(i).Set(redactCopy(v.Index(i), mode))
		}
		return out
	case reflect.Map:
		// Keys are names and stay; values follow the mode.
		if v.IsNil() {
			return reflect.Zero(t)
		}
		out := reflect.MakeMapWithSize(t, v.Len())
		for it := v.MapRange(); it.Next(); {
			out.SetMapIndex(it.Key(), redactCopy(it.Value(), mode))
		}
		return out
	case reflect.Struct:
		out := reflect.New(t).Elem()
		for i := range t.NumField() {
			out.Field(i).Set(redactCopy(v.Field(i), fieldMode(t.Field(i), mode)))
		}
		return out
	}
	panic(fmt.Sprintf("config: %s values can't be redacted", v.Kind()))
}

// Redacted returns a deep copy of c with its secrets hidden.
func (c *Config) Redacted() *Config {
	cp := redactCopy(reflect.ValueOf(c).Elem(), modeSecret).Interface().(Config)
	return &cp
}

// Effective returns c with its secrets hidden, as nested maps keyed by
// YAML name, with durations, sizes and limits written as in the file.
// Fields the file can't set are left out.
func (c *Config) Effective() map[string]any {
	return yamlKeyed(redactCopy(reflect.ValueOf(c).Elem(), modeSecret)).(map[string]any)
}

var (
	textMarshalerType = reflect.TypeFor[encoding.TextMarshaler]()
	templateSpecType  = reflect.TypeFor[TemplateSpec]()
)

// yamlKeyed converts a value to plain maps, slices and scalars.
func yamlKeyed(v reflect.Value) any {
	if v.Type().Implements(textMarshalerType) {
		b, _ := v.Interface().(encoding.TextMarshaler).MarshalText()
		return string(b)
	}
	switch v.Kind() {
	case reflect.Slice:
		out := make([]any, v.Len())
		for i := range out {
			out[i] = yamlKeyed(v.Index(i))
		}
		return out
	case reflect.Struct:
		t := v.Type()
		out := make(map[string]any, t.NumField())
		for i := range t.NumField() {
			if name := yamlName(t.Field(i)); name != "" {
				out[name] = yamlKeyed(v.Field(i))
			}
		}
		return out
	}
	return v.Interface()
}

// LogValue logs c as its Effective view.
func (c *Config) LogValue() slog.Value { return slog.AnyValue(c.Effective()) }
