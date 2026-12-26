package config

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
)

// Template field kinds, for forms that edit a template one field at a
// time.
const (
	FieldText = "text"
	FieldBool = "bool"
	FieldInt  = "int"
	FieldList = "list"
	// FieldMap is provider_options: one name=value per line.
	FieldMap = "map"
)

// TemplateFieldKinds maps the dotted key of every template field to its
// kind: text (durations and sizes included), bool, int, list or map.
func TemplateFieldKinds() map[string]string {
	out := map[string]string{}
	fieldKinds("", reflect.TypeFor[TemplateSettings](), out)
	return out
}

func fieldKinds(prefix string, t reflect.Type, out map[string]string) {
	for key, f := range specFields(t) {
		ft := f.Type
		switch {
		case isText(ft) || ft.Kind() == reflect.String:
			out[prefix+key] = FieldText
		case ft.Kind() == reflect.Struct:
			fieldKinds(prefix+key+".", ft, out)
		case ft.Kind() == reflect.Bool:
			out[prefix+key] = FieldBool
		case ft.Kind() == reflect.Int:
			out[prefix+key] = FieldInt
		case ft.Kind() == reflect.Map:
			out[prefix+key] = FieldMap
		default:
			out[prefix+key] = FieldList
		}
	}
}

// SpecFromValues returns the spec setting each dotted key in values to
// its value as a form gives it: a list is comma-separated, a map is one
// name=value per line (a line without = is a name with no value), a bool is
// "true" or anything else for false, and a number that doesn't parse is
// kept as text, so ResolveTemplate reports it against its key, as it does
// a key that isn't a template field. Values that make no spec return "",
// which can't be saved.
func SpecFromValues(values map[string]string) TemplateSpec {
	spec, _ := specFromMap(mapFromValues(TemplateFieldKinds(), values))
	return spec
}

// mapFromValues is SpecFromValues for the fields with the kinds.
func mapFromValues(kinds, values map[string]string) map[string]any {
	m := map[string]any{}
	for key, text := range values {
		var v any = text
		switch kinds[key] {
		case FieldBool:
			v = text == "true"
		case FieldInt:
			// Written anew, as Atoi reads 010 and +10, which aren't JSON.
			if n, err := strconv.Atoi(strings.TrimSpace(text)); err == nil {
				v = json.Number(strconv.Itoa(n))
			}
		case FieldList:
			list := []any{}
			for part := range strings.SplitSeq(text, ",") {
				if part = strings.TrimSpace(part); part != "" {
					list = append(list, part)
				}
			}
			v = list
		case FieldMap:
			v = parseOptionLines(text)
		}
		setPath(m, strings.Split(key, "."), v)
	}
	return m
}

// setPath sets the value at the path of keys in m, making the objects on
// the way.
func setPath(m map[string]any, path []string, v any) {
	for _, k := range path[:len(path)-1] {
		sub, ok := m[k].(map[string]any)
		if !ok {
			sub = map[string]any{}
			m[k] = sub
		}
		m = sub
	}
	m[path[len(path)-1]] = v
}

// parseOptionLines reads name=value lines, skipping blank ones; names and
// values are trimmed.
func parseOptionLines(text string) map[string]any {
	out := map[string]any{}
	for line := range strings.Lines(text) {
		name, value, _ := strings.Cut(line, "=")
		if name = strings.TrimSpace(name); name != "" || strings.TrimSpace(value) != "" {
			out[name] = strings.TrimSpace(value)
		}
	}
	return out
}

// NormalizeOptionLines writes name=value lines as FlatValues does: sorted
// by name, trimmed, without blank lines.
func NormalizeOptionLines(text string) string {
	opts := ProviderOptions{}
	for k, v := range parseOptionLines(text) {
		opts[k], _ = v.(string)
	}
	return opts.Lines()
}
