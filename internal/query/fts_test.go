package query

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

var ftsSchema = Schema{
	Fields: map[string]Field{
		"name":   {Column: "name"},
		"output": {Column: "id IN (M ?)", Kind: FullText, Match: "output"},
		"any":    {Column: "id IN (M ?)", Kind: FullText},
	},
	FreeMatch:        "id IN (F ?)",
	FreeMatchColumns: "{output commands}",
}

func TestCompileFullText(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		q     string
		where string
		args  []any
	}{
		{"kubectl", "id IN (F ?)", []any{`{output commands} : "kubectl"`}},
		{`"go test"`, "id IN (F ?)", []any{`{output commands} : "go test"`}},
		{`"say \"hi\""`, "id IN (F ?)", []any{`{output commands} : "say ""hi"""`}},
		{"kube*", "id IN (F ?)", []any{`{output commands} : "kube" *`}},
		{`a\*bc*`, "id IN (F ?)", []any{`{output commands} : "a*bc" *`}},
		{"go*", "id IN (F ?)", []any{`{output commands} : "go" *`}},
		{"ét*", "id IN (F ?)", []any{`{output commands} : "ét" *`}},
		{"output:panic", "id IN (M ?)", []any{`output : "panic"`}},
		{"any:panic", "id IN (M ?)", []any{`"panic"`}},
		{"output:pan*", "id IN (M ?)", []any{`output : "pan" *`}},
		{"output:(a, b)", "id IN (M ?)", []any{`output : ("a" OR "b")`}},
		{"-kubectl name:x", "(NOT COALESCE((id IN (F ?)), FALSE) AND COALESCE(name, '') = ? COLLATE NOCASE)",
			[]any{`{output commands} : "kubectl"`, "x"}},
	} {
		c, err := ftsSchema.Compile(tc.q)
		if err != nil {
			t.Errorf("Compile(%q): %v", tc.q, err)
			continue
		}
		if c.Where != tc.where || !reflect.DeepEqual(c.Args, tc.args) {
			t.Errorf("Compile(%q) = %q %#v\nwant %q %#v", tc.q, c.Where, c.Args, tc.where, tc.args)
		}
	}
}

func TestCompileFullTextErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		q   string
		msg string
	}{
		{"k*be", "with * only at the end"},
		{"k?be", "with * only at the end"},
		{"*", "needs a word"},
		{"output:k*b", "with * only at the end"},
		{"output:*", "is a text search field"},
		{"output:>3", "is a text search field"},
		{`""`, "needs a word"},
		{`" "*`, "needs a word"},
		{"e*", "at least 2 letters"},
		{"output:e*", "at least 2 letters"},
		{`go.*`, "at least 2 letters"},
		{"aa* OR bb* OR cc* OR dd* OR ee* OR ff* OR gg* OR hh* OR ii*", "at most 8 words ending in *"},
	} {
		_, err := ftsSchema.Compile(tc.q)
		var pe *ParseError
		if !errors.As(err, &pe) || !strings.Contains(pe.Msg, tc.msg) {
			t.Errorf("Compile(%q) = %v, want %q", tc.q, err, tc.msg)
		}
	}
}

func TestMaxPrefixes(t *testing.T) {
	t.Parallel()
	if _, err := ftsSchema.Compile("aa* OR bb* OR cc* OR dd* OR ee* OR ff* OR gg* OR hh* OR word"); err != nil {
		t.Errorf("eight prefixes: %v", err)
	}
}

func TestHighlights(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ q, want string }{
		{"", ""},
		{"name:x", ""},
		{"kubectl -secret output:panic", `{output commands} : "kubectl" OR output : "panic"`},
		{"-(a OR -b)", `{output commands} : "b"`},
		{"k?b ok @x:1 nope:1", `{output commands} : "ok"`},
	} {
		n, err := Parse(tc.q)
		if err != nil {
			t.Fatal(err)
		}
		if got := ftsSchema.Highlights(n); got != tc.want {
			t.Errorf("Highlights(%q) = %q, want %q", tc.q, got, tc.want)
		}
	}
	if got := testSchema.Highlights(Leaf{Op: OpText, Value: "x"}); got != "" {
		t.Errorf("a schema without FreeMatch highlights %q", got)
	}
}

func TestLikePrefix(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		p, want string
		ok      bool
	}{
		{"ab%", "ab", true},
		{`a\%b%`, "a%b", true},
		{"ab", "", false},
		{"a%b", "", false},
		{"a_%", "", false},
	} {
		got, ok := likePrefix(tc.p)
		if got != tc.want || ok != tc.ok {
			t.Errorf("likePrefix(%q) = %q %v", tc.p, got, ok)
		}
	}
}
