package config

import (
	"encoding"
	"fmt"
	"reflect"
	"strconv"
	"strings"
)

// EnvPrefix starts every environment variable Tidepool reads.
const EnvPrefix = "TIDEPOOL_"

// Environment variables, in the Logpond style: every key has exactly one
// variable, named after its path, upper-cased with dots as underscores
// (defaults.idle_timeout is TIDEPOOL_DEFAULTS_IDLE_TIMEOUT). A list is
// comma-separated. A field the file can't set (yaml:"-") is read from the
// variable its env tag names, if it has one.

var textUnmarshalerType = reflect.TypeFor[encoding.TextUnmarshaler]()

// isText reports whether a value of type t reads itself from text.
func isText(t reflect.Type) bool { return reflect.PointerTo(t).Implements(textUnmarshalerType) }

// yamlName is a field's YAML key, or "" for a field the file can't set.
func yamlName(f reflect.StructField) string {
	name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
	if name == "-" {
		return ""
	}
	return name
}

// joinPath appends a key to a dotted path.
func joinPath(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

// EnvName is the environment variable for a dotted key path.
func EnvName(path string) string {
	return EnvPrefix + strings.ToUpper(strings.ReplaceAll(path, ".", "_"))
}

// envVar is the variable a field is read from: its path name, or for a
// field the file can't set, the name its env tag gives, if any.
func envVar(f reflect.StructField, path string) string {
	if path != "" {
		return EnvName(path)
	}
	if name := f.Tag.Get("env"); name != "" {
		return EnvPrefix + name
	}
	return ""
}

func applyEnv(c *Config, lookup LookupEnv) error {
	return walkEnv(reflect.ValueOf(c).Elem(), "", lookup)
}

func walkEnv(v reflect.Value, path string, lookup LookupEnv) error {
	t := v.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		fv := v.Field(i)
		p := ""
		if name := yamlName(f); name != "" {
			p = joinPath(path, name)
			if f.Type.Kind() == reflect.Struct && !isText(f.Type) {
				if err := walkEnv(fv, p, lookup); err != nil {
					return err
				}
				continue
			}
		}
		name := envVar(f, p)
		if name == "" {
			continue
		}
		s, ok := lookup(name)
		if !ok {
			continue
		}
		if err := setValue(fv, s); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

// setValue sets fv from an environment variable's text.
func setValue(fv reflect.Value, s string) error {
	if isText(fv.Type()) {
		return fv.Addr().Interface().(encoding.TextUnmarshaler).UnmarshalText([]byte(s))
	}
	switch fv.Kind() {
	case reflect.String:
		fv.SetString(s)
	case reflect.Int:
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil {
			return fmt.Errorf("invalid whole number %q", s)
		}
		fv.SetInt(int64(n))
	case reflect.Bool:
		b, err := strconv.ParseBool(strings.TrimSpace(s))
		if err != nil {
			return fmt.Errorf("invalid boolean %q (use true or false)", s)
		}
		fv.SetBool(b)
	case reflect.Slice:
		return setSlice(fv, s)
	default:
		return fmt.Errorf("unsupported field kind %s", fv.Kind())
	}
	return nil
}

// setSlice sets a list from comma-separated values. An empty variable
// sets an empty list.
func setSlice(fv reflect.Value, s string) error {
	out := reflect.MakeSlice(fv.Type(), 0, 0)
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		e := reflect.New(fv.Type().Elem()).Elem()
		if err := setValue(e, part); err != nil {
			return err
		}
		out = reflect.Append(out, e)
	}
	fv.Set(out)
	return nil
}
