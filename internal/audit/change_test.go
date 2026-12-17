package audit

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestSecret(t *testing.T) {
	t.Parallel()
	for key, want := range map[string]bool{
		"password":          true,
		"Password":          true,
		"new_password":      true,
		"password_hash":     true,
		"token":             true,
		"join_token":        true,
		"Join-Token":        true,
		"token_hash":        true,
		"secret":            true,
		"secret_access_key": true,
		"client_secret":     true,
		"private_key":       true,
		"ssh_private_key":   true,
		"api_key":           true,
		"credentials":       true,
		"cookie":            true,
		"authorization":     true,
		"passphrase":        true,
		"otp":               true,
		"token_id":          false,
		"token_name":        false,
		"public_key":        false,
		"fingerprint":       false,
		"name":              false,
		"secretary":         false,
		"hashtag":           false,
		"session_id":        true,
		"sessionId":         true,
		"apiKey":            true,
		"APIKey":            true,
		"apikey":            true,
		"accessToken":       true,
		"clientSecret":      true,
		"privateKey":        true,
		"passwordHash":      true,
		"userpassword":      true,
		"passwd":            true,
		"tokens":            true,
		"refresh.token":     true,
		"tokenID":           false,
		"tokenName":         false,
		"sessionCount":      false,
		"":                  false,
		"_":                 false,
		"sha256":            false,
	} {
		if got := Secret(key); got != want {
			t.Errorf("Secret(%q) = %v, want %v", key, got, want)
		}
	}
}

func TestRedactNested(t *testing.T) {
	t.Parallel()
	in := map[string]any{
		"name":     "s3",
		"password": "hunter2",
		"config": map[string]any{
			"bucket":            "b",
			"secret_access_key": "AKIA",
			"list":              []any{map[string]any{"token": "x", "keep": 1}, "plain"},
		},
		"stores": []map[string]any{{"api_key": "k", "id": "a"}},
		"typed":  map[string]string{"apiKey": "k", "region": "r"},
		"struct": struct {
			Name     string `json:"name"`
			Password string `json:"password"`
		}{"n", "p"},
	}
	got := Redact(in)
	want := map[string]any{
		"name": "s3",
		"config": map[string]any{
			"bucket": "b",
			"list":   []any{map[string]any{"keep": json.Number("1")}, "plain"},
		},
		"stores": []any{map[string]any{"id": "a"}},
		"typed":  map[string]any{"region": "r"},
		"struct": map[string]any{"name": "n"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Redact = %#v, want %#v", got, want)
	}
	if in["password"] != "hunter2" {
		t.Error("Redact changed its input")
	}
	if Redact(7) != json.Number("7") {
		t.Error("Redact changed a scalar")
	}
	if Redact(make(chan int)) != nil {
		t.Error("Redact kept a value that doesn't marshal")
	}
}

func TestChange(t *testing.T) {
	t.Parallel()
	before := map[string]any{"id": "u1", "name": "vera", "role": "developer", "shell": "bash", "password": "a", "uid": 1}
	after := map[string]any{"id": "u1", "name": "vera", "role": "admin", "shell": "bash", "password": "b", "uid": 1.0}
	got := Change(before, after)
	want := map[string]any{
		"before": map[string]any{"id": "u1", "name": "vera", "role": "developer"},
		"after":  map[string]any{"id": "u1", "name": "vera", "role": "admin"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Change update = %v, want %v", got, want)
	}
	if got := Change(nil, map[string]any{"id": "k", "token": "tp_x"}); !reflect.DeepEqual(got, map[string]any{"after": map[string]any{"id": "k"}}) {
		t.Errorf("Change create = %v", got)
	}
	if got := Change(map[string]any{"id": "k"}, nil); !reflect.DeepEqual(got, map[string]any{"before": map[string]any{"id": "k"}}) {
		t.Errorf("Change delete = %v", got)
	}
	type user struct {
		ID       string `json:"id"`
		Role     string `json:"role"`
		Password string `json:"password"`
	}
	got = Change(user{"u", "a", "x"}, &user{"u", "b", "y"})
	if !reflect.DeepEqual(got, map[string]any{"before": map[string]any{"id": "u", "role": "a"}, "after": map[string]any{"id": "u", "role": "b"}}) {
		t.Errorf("Change of structs = %v", got)
	}
	if got := Change(nil, nil); got != nil {
		t.Errorf("Change(nil, nil) = %v, want nil", got)
	}
	// A key only one side has is a change.
	got = Change(map[string]any{"a": 1}, map[string]any{"b": 2})
	if !reflect.DeepEqual(got, map[string]any{"before": map[string]any{"a": json.Number("1")}, "after": map[string]any{"b": json.Number("2")}}) {
		t.Errorf("Change of added and removed keys = %v", got)
	}
}

func TestJSONEqual(t *testing.T) {
	t.Parallel()
	if !jsonEqual(map[string]any{"a": 1}, map[string]any{"a": 1.0}) {
		t.Error("1 and 1.0 should be equal")
	}
	if jsonEqual(make(chan int), make(chan int)) {
		t.Error("values that don't marshal should not be equal")
	}
	if !jsonEqual(json.Number("1e400"), json.Number("1e400")) {
		t.Error("equal numbers out of float64's range should be equal")
	}
}

func TestEncodeDetails(t *testing.T) {
	t.Parallel()
	if got := encodeDetails(nil); got != "" {
		t.Errorf("encodeDetails(nil) = %q", got)
	}
	if got := encodeDetails(map[string]any{"c": make(chan int)}); got != `{"error":"details not serializable"}` {
		t.Errorf("unserializable details = %q", got)
	}
	got := encodeDetails(map[string]any{"password": "p", "after": map[string]any{"token": "t", "x": 1}})
	if got != `{"after":{"x":1}}` {
		t.Errorf("encodeDetails = %q", got)
	}
	if got := encodeDetails(map[string]any{"html": "<a&b>"}); got != `{"html":"<a&b>"}` {
		t.Errorf("encodeDetails escaped HTML: %q", got)
	}
}

func TestEncodeDetailsTruncates(t *testing.T) {
	t.Parallel()
	decode := func(s string) map[string]any {
		t.Helper()
		if len(s) > MaxDetailsBytes {
			t.Fatalf("details of %d bytes are over the cap", len(s))
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	// Values are cut, keeping every changed key under before and after.
	long := strings.Repeat("x", MaxDetailsBytes)
	m := decode(encodeDetails(map[string]any{
		"before": map[string]any{"id": "u", "bio": long, "nested": map[string]any{"a": long}},
		"after":  map[string]any{"id": "u", "bio": "short"},
		"note":   long,
		"small":  1,
	}))
	if m["truncated"] != true || m["small"] != 1.0 {
		t.Errorf("cut details = %v", m)
	}
	before := m["before"].(map[string]any)
	if before["id"] != "u" || len(before["bio"].(string)) > 1100 || !strings.HasSuffix(before["bio"].(string), "…") {
		t.Errorf("cut before = %v", before)
	}
	if _, ok := before["nested"].(string); !ok {
		t.Errorf("a long nested value should be cut to its JSON text: %v", before["nested"])
	}
	if m["after"].(map[string]any)["bio"] != "short" {
		t.Errorf("a short value was cut: %v", m["after"])
	}
	// Too many keys for cut values to fit: only the key names stay.
	many := map[string]any{}
	for i := range 600 {
		many[fmt.Sprintf("field_%03d", i)] = long
	}
	m = decode(encodeDetails(map[string]any{"after": many, "b": 1, "a": 2}))
	if m["truncated"] != true || !reflect.DeepEqual(m["keys"], []any{"a", "after", "b"}) || len(m["after"].([]any)) != 600 {
		t.Errorf("key-list details = %v", m)
	}
	// Even the key names don't fit.
	huge := map[string]any{}
	for i := range 2000 {
		huge[fmt.Sprintf("a_rather_long_field_name_%04d", i)] = 1
	}
	if got := encodeDetails(huge); got != `{"truncated":true}` {
		t.Errorf("huge details = %.80s", got)
	}
}

func TestCut(t *testing.T) {
	t.Parallel()
	if got := cut("abc", 5); got != "abc" {
		t.Errorf("cut short = %q", got)
	}
	if got := cut("héllo", 2); got != "h" {
		t.Errorf("cut inside a rune = %q, want h", got)
	}
	if got := cut("abcdef", 3); got != "abc" {
		t.Errorf("cut = %q", got)
	}
}
