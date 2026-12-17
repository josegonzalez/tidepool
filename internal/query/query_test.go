package query

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestParseTrees(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		q    string
		want Node
	}{
		{"", nil},
		{"   ", nil},
		{"action:user.update", Leaf{Field: "action", Op: OpEq, Value: "user.update", Col: 1}},
		{"Action:x", Leaf{Field: "action", Op: OpEq, Value: "x", Col: 1}},
		{`who:"a b \" \\ \n"`, Leaf{Field: "who", Op: OpEq, Value: `a b " \ \n`, Quoted: true, Col: 1}},
		{"action:user.*", Leaf{Field: "action", Op: OpPrefix, Value: "user.", Col: 1}},
		{`action:a\**`, Leaf{Field: "action", Op: OpPrefix, Value: "a*", Col: 1}},
		{`action:a\*`, Leaf{Field: "action", Op: OpEq, Value: "a*", Col: 1}},
		{`action:a\\*`, Leaf{Field: "action", Op: OpPrefix, Value: `a\`, Col: 1}},
		{"action:*.a?d", Leaf{Field: "action", Op: OpLike, Value: "%.a_d", Col: 1}},
		{`action:x_\?*y`, Leaf{Field: "action", Op: OpLike, Value: `x\_?%y`, Col: 1}},
		{"target:*", Leaf{Field: "target", Op: OpExists, Col: 1}},
		{`target:"*"`, Leaf{Field: "target", Op: OpEq, Value: "*", Quoted: true, Col: 1}},
		{"status:>=400", Leaf{Field: "status", Op: OpGte, Value: "400", Col: 1}},
		{"status:>4", Leaf{Field: "status", Op: OpGt, Value: "4", Col: 1}},
		{"status:<4", Leaf{Field: "status", Op: OpLt, Value: "4", Col: 1}},
		{"status:<=4", Leaf{Field: "status", Op: OpLte, Value: "4", Col: 1}},
		{"status:[400 TO 499]", Group{Children: []Node{
			Leaf{Field: "status", Op: OpGte, Value: "400", Col: 1}, Leaf{Field: "status", Op: OpLte, Value: "499", Col: 1}}}},
		{"status:{400 to *}", Leaf{Field: "status", Op: OpGt, Value: "400", Col: 1}},
		{"status:{* TO 5}", Leaf{Field: "status", Op: OpLt, Value: "5", Col: 1}},
		{"status:[* TO *]", Leaf{Field: "status", Op: OpExists, Col: 1}},
		{`status:["*" TO "*"]`, Group{Children: []Node{
			Leaf{Field: "status", Op: OpGte, Value: "*", Quoted: true, Col: 1}, Leaf{Field: "status", Op: OpLte, Value: "*", Quoted: true, Col: 1}}}},
		{"action:(a, b OR c)", Leaf{Field: "action", Op: OpIn, Values: []Value{{Text: "a"}, {Text: "b"}, {Text: "c"}}, Col: 1}},
		{"action:(a)", Leaf{Field: "action", Op: OpEq, Value: "a", Col: 1}},
		{"@after.role:admin", Leaf{Path: "after.role", Op: OpEq, Value: "admin", Col: 1}},
		{"who:vera@example.com", Leaf{Field: "who", Op: OpEq, Value: "vera@example.com", Col: 1}},
		{"vera@example.com", Leaf{Op: OpText, Value: "vera@example.com", Col: 1}},
		{"who:a@*", Leaf{Field: "who", Op: OpPrefix, Value: "a@", Col: 1}},
		{"@reason", Leaf{Path: "reason", Op: OpExists, Col: 1}},
		{"idle", Leaf{Op: OpText, Value: "idle", Col: 1}},
		{`a\*b`, Leaf{Op: OpText, Value: "a*b", Col: 1}},
		{`"two words"`, Leaf{Op: OpText, Value: "two words", Col: 1}},
		{"we*b", Leaf{Op: OpTextLike, Value: "%we%b%", Col: 1}},
		{"café", Leaf{Op: OpText, Value: "café", Col: 1}},
		{"a b", Group{Children: []Node{Leaf{Op: OpText, Value: "a", Col: 1}, Leaf{Op: OpText, Value: "b", Col: 3}}}},
		{"a and b", Group{Children: []Node{Leaf{Op: OpText, Value: "a", Col: 1}, Leaf{Op: OpText, Value: "b", Col: 7}}}},
		{"a OR b c", Group{Or: true, Children: []Node{
			Leaf{Op: OpText, Value: "a", Col: 1},
			Group{Children: []Node{Leaf{Op: OpText, Value: "b", Col: 6}, Leaf{Op: OpText, Value: "c", Col: 8}}}}}},
		{"-who:x", Group{Not: true, Children: []Node{Leaf{Field: "who", Op: OpEq, Value: "x", Col: 2}}}},
		{"- x", Group{Not: true, Children: []Node{Leaf{Op: OpText, Value: "x", Col: 3}}}},
		{"NOT (a OR b)", Group{Not: true, Children: []Node{Group{Or: true, Children: []Node{
			Leaf{Op: OpText, Value: "a", Col: 6}, Leaf{Op: OpText, Value: "b", Col: 11}}}}}},
	} {
		got, err := Parse(tc.q)
		if err != nil {
			t.Errorf("Parse(%q): %v", tc.q, err)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("Parse(%q) =\n %#v\nwant\n %#v", tc.q, got, tc.want)
		}
	}
}

func TestParseErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		q   string
		col int
		msg string
	}{
		{`who:"open`, 5, "unclosed quoted string"},
		{"who:\"\xff\"", 5, "invalid UTF-8"},
		{"\xff", 1, "invalid UTF-8"},
		{"a ! b", 3, `unexpected character '!'`},
		{`a\b`, 2, "a backslash outside quotes"},
		{"(a", 3, "expected ')' to close the '(' at column 1"},
		{"a)", 2, "unexpected ')'"},
		{"a OR", 5, "unexpected the end of the query"},
		{":x", 1, "unexpected ':'"},
		{`a\*:x`, 1, "a field name can't hold a backslash"},
		{"who:", 5, "expected a value after ':'"},
		{"who:)", 5, "expected a value after ':'"},
		{"status:>", 9, "expected a value, found the end of the query"},
		{"status:[1 2]", 11, "expected TO in the range at column 8"},
		{"status:[1 TO 2}", 15, "expected ']' to close the range at column 8"},
		{"status:{1 TO 2]", 15, "expected '}' to close the range at column 8"},
		{"status:[ TO 2]", 13, "expected TO"},
		{"status:[1 TO ]", 14, "expected a value"},
		{"who:(a b)", 8, "expected ')' to close the list at column 5"},
		{"who:(,)", 6, "expected a value"},
		{"@", 1, "expected a key path"},
		{"@a*:x", 1, "expected a key path"},
		{"NOT", 4, "unexpected the end of the query"},
		{strings.Repeat("(", MaxDepth+1) + "a" + strings.Repeat(")", MaxDepth+1), MaxDepth + 1, "nests deeper"},
		{strings.Repeat("-(", 17) + "a" + strings.Repeat(")", 17), MaxDepth + 1, "nests deeper"},
		{strings.Repeat("a", MaxQueryBytes+1), MaxQueryBytes + 1, "longer than"},
		{strings.Repeat("a ", MaxLeaves+1), 2*MaxLeaves + 1, "more than 200 comparisons"},
		{"(" + strings.Repeat("a ", MaxLeaves) + ") b", 2*MaxLeaves + 4, "more than 200 comparisons"},
	} {
		_, err := Parse(tc.q)
		var pe *ParseError
		if !errors.As(err, &pe) {
			t.Errorf("Parse(%q) = %v, want a ParseError", tc.q, err)
			continue
		}
		if pe.Col != tc.col || !strings.Contains(pe.Msg, tc.msg) {
			t.Errorf("Parse(%q) = column %d %q, want column %d containing %q", tc.q, pe.Col, pe.Msg, tc.col, tc.msg)
		}
		if !strings.Contains(pe.Error(), fmt.Sprintf("column %d", pe.Col)) {
			t.Errorf("Error() = %q", pe.Error())
		}
	}
	// MaxLeaves comparisons are fine.
	if _, err := Parse(strings.Repeat("a ", MaxLeaves)); err != nil {
		t.Errorf("leaves at the limit: %v", err)
	}
	// Nesting to exactly the limit is fine.
	if _, err := Parse(strings.Repeat("(", MaxDepth) + "a" + strings.Repeat(")", MaxDepth)); err != nil {
		t.Errorf("nesting at the limit: %v", err)
	}
}

var testSchema = Schema{
	Fields: map[string]Field{
		"name":   {Column: "name"},
		"result": {Column: "outcome", Aliases: map[string]string{"failed": "failure"}},
		"status": {Column: "status", Kind: Number},
	},
	FreeText: []string{"name", "details"},
	JSON:     "details",
}

func TestCompile(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		q     string
		where string
		args  []any
	}{
		{"", "1", nil},
		{"name:vera", "COALESCE(name, '') = ? COLLATE NOCASE", []any{"vera"}},
		{"result:FAILED", "COALESCE(outcome, '') = ? COLLATE NOCASE", []any{"failure"}},
		{"result:(failed, ok)", "COALESCE(outcome, '') COLLATE NOCASE IN (?, ?)", []any{"failure", "ok"}},
		{"name:*", "COALESCE(name, '') != ''", nil},
		{"name:v_*", `COALESCE(name, '') LIKE ? ESCAPE '\'`, []any{`v\_%`}},
		{"name:*a", `COALESCE(name, '') LIKE ? ESCAPE '\'`, []any{`%a`}},
		{"status:404", "status = ?", []any{int64(404)}},
		{"status:(1, 2)", "status IN (?, ?)", []any{int64(1), int64(2)}},
		{"status:*", "status IS NOT NULL", nil},
		{"status:4*", `COALESCE(CAST(status AS TEXT), '') LIKE ? ESCAPE '\'`, []any{"4%"}},
		{"status:[400 TO 499]", "(status >= ? AND status <= ?)", []any{int64(400), int64(499)}},
		{"status:<300", "status < ?", []any{int64(300)}},
		{"@after.role:admin", "json_extract(details, ?) = ? COLLATE NOCASE", []any{"$.after.role", "admin"}},
		{"@count:3", "json_extract(details, ?) = ?", []any{"$.count", int64(3)}},
		{"@count:>3", "json_extract(details, ?) > ?", []any{"$.count", int64(3)}},
		{"@a:(x, 2)", "json_extract(details, ?) COLLATE NOCASE IN (?, ?)", []any{"$.a", "x", int64(2)}},
		{"@a:x*", `COALESCE(CAST(json_extract(details, ?) AS TEXT), '') LIKE ? ESCAPE '\'`, []any{"$.a", "x%"}},
		{"@a", "json_extract(details, ?) IS NOT NULL", []any{"$.a"}},
		{"@n:1.5", "json_extract(details, ?) = ?", []any{"$.n", 1.5}},
		{"@n:1e2", "json_extract(details, ?) = ?", []any{"$.n", 100.0}},
		{"@n:99999999999999999999", "json_extract(details, ?) = ?", []any{"$.n", 1e20}},
		{`@n:"7"`, "json_extract(details, ?) = ? COLLATE NOCASE", []any{"$.n", "7"}},
		{"@n:nan", "json_extract(details, ?) = ? COLLATE NOCASE", []any{"$.n", "nan"}},
		{"@n:inf", "json_extract(details, ?) = ? COLLATE NOCASE", []any{"$.n", "inf"}},
		{"@n:0x10", "json_extract(details, ?) = ? COLLATE NOCASE", []any{"$.n", "0x10"}},
		{`@n:>"5"`, "json_extract(details, ?) > ?", []any{"$.n", "5"}},
		{`@a:("x", 2, "3")`, "json_extract(details, ?) COLLATE NOCASE IN (?, ?, ?)", []any{"$.a", "x", int64(2), "3"}},
		{"name:vera@example.com", "COALESCE(name, '') = ? COLLATE NOCASE", []any{"vera@example.com"}},
		{"-@a:7", "NOT COALESCE((json_extract(details, ?) = ?), FALSE)", []any{"$.a", int64(7)}},
		{`"50%"`, `(COALESCE(name, '') LIKE ? ESCAPE '\' OR COALESCE(details, '') LIKE ? ESCAPE '\')`, []any{`%50\%%`, `%50\%%`}},
		{"w?b", `(COALESCE(name, '') LIKE ? ESCAPE '\' OR COALESCE(details, '') LIKE ? ESCAPE '\')`, []any{`%w_b%`, `%w_b%`}},
		{"-name:a OR name:b", "(NOT COALESCE((COALESCE(name, '') = ? COLLATE NOCASE), FALSE) OR COALESCE(name, '') = ? COLLATE NOCASE)", []any{"a", "b"}},
		{"name:a status:1", "(COALESCE(name, '') = ? COLLATE NOCASE AND status = ?)", []any{"a", int64(1)}},
		{`name:"'; DROP TABLE x; --"`, "COALESCE(name, '') = ? COLLATE NOCASE", []any{"'; DROP TABLE x; --"}},
	} {
		c, err := testSchema.Compile(tc.q)
		if err != nil {
			t.Errorf("Compile(%q): %v", tc.q, err)
			continue
		}
		if c.Where != tc.where || !reflect.DeepEqual(c.Args, tc.args) {
			t.Errorf("Compile(%q) = %q %#v\nwant %q %#v", tc.q, c.Where, c.Args, tc.where, tc.args)
		}
	}
}

func TestCompileErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		s   Schema
		q   string
		col int
		msg string
	}{
		{testSchema, "(", 2, "unexpected"},
		{testSchema, "a nope:1", 3, `unknown field "nope"; the fields are name, result, status`},
		{testSchema, "name:>1", 1, "name is a text field"},
		{testSchema, "status:abc", 1, `status takes a number, not "abc"`},
		{testSchema, "status:nan", 1, `status takes a number, not "nan"`},
		{testSchema, "status:0x10", 1, "takes a number"},
		{testSchema, "status:(1, x)", 1, "takes a number"},
		{testSchema, "@a.b-c:1", 1, "@a.b-c is not a key path"},
		{Schema{}, "@a:1", 1, "@ paths aren't supported here"},
		{Schema{}, "  word", 3, "free text isn't supported here"},
	} {
		_, err := tc.s.Compile(tc.q)
		var pe *ParseError
		if !errors.As(err, &pe) || pe.Col != tc.col || !strings.Contains(pe.Msg, tc.msg) {
			t.Errorf("Compile(%q) = %v, want column %d containing %q", tc.q, err, tc.col, tc.msg)
		}
	}
	if _, err := testSchema.CompileNode(&Group{}); err == nil {
		t.Error("an unknown node type compiled")
	}
}

func TestEscapeLike(t *testing.T) {
	t.Parallel()
	if got := EscapeLike(`a%b_c\d`); got != `a\%b\_c\\d` {
		t.Errorf("EscapeLike = %q", got)
	}
}

func TestWordRunes(t *testing.T) {
	t.Parallel()
	for q, want := range map[string]Node{
		// A decomposed e-acute keeps its combining mark.
		"cafe\u0301": Leaf{Op: OpText, Value: "cafe\u0301", Col: 1},
		// Persian writes a zero width non-joiner inside words.
		"\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645": Leaf{Op: OpText, Value: "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", Col: 1},
	} {
		got, err := Parse(q)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("Parse(%q) = %#v, %v", q, got, err)
		}
	}
	// A mark or joiner can't start a word; an emoji isn't a word.
	for _, q := range []string{"\u0301a", "\u200ca", "a \U0001f642"} {
		if _, err := Parse(q); err == nil {
			t.Errorf("Parse(%q) succeeded", q)
		}
	}
	// A joiner after a joiner ends the word, so the second is an error.
	if _, err := Parse("a\u200c\u200cb"); err == nil {
		t.Error("two joiners in a row parsed")
	}
}
