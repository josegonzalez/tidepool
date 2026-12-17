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
)

// TemplateFieldKinds maps the dotted key of every template field to its
// kind: text (durations and sizes included), bool, int or list.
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
		default:
			out[prefix+key] = FieldList
		}
	}
}

// SpecFromValues returns the spec setting each dotted key in values to
// its value as a form gives it: a list is comma-separated, a bool is
// "true" or anything else for false, and a number that doesn't parse is
// kept as text, so ResolveTemplate reports it against its key, as it does
// a key that isn't a template field.
func SpecFromValues(values map[string]string) TemplateSpec {
	kinds := TemplateFieldKinds()
	m := map[string]any{}
	for key, text := range values {
		var v any = text
		switch kinds[key] {
		case FieldBool:
			v = text == "true"
		case FieldInt:
			if _, err := strconv.Atoi(strings.TrimSpace(text)); err == nil {
				v = json.Number(strings.TrimSpace(text))
			}
		case FieldList:
			list := []any{}
			for part := range strings.SplitSeq(text, ",") {
				if part = strings.TrimSpace(part); part != "" {
					list = append(list, part)
				}
			}
			v = list
		}
		setPath(m, strings.Split(key, "."), v)
	}
	spec, _ := specFromMap(m)
	return spec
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
