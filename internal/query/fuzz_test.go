package query

import (
	"errors"
	"strings"
	"testing"
)

// FuzzParse checks that any input either parses and compiles to a clause
// whose placeholders match its arguments, or fails with a ParseError
// pointing inside the query, and never panics. Its seeds run with the
// unit tests; `go test -fuzz FuzzParse ./internal/query` explores more.
func FuzzParse(f *testing.F) {
	for _, seed := range []string{
		"", "a", `"a b"`, "who:vera", "action:user.*", "action:*.?dd", `a\*b`, "status:[400 TO 499]",
		"status:{* TO 5}", "status:>=400", "action:(a, b OR c)", "@after.role:admin", "@x", "-who:a",
		"NOT (a OR b) AND c", "café", "café", "((a))", `who:"\"x\\"`, "a OR", "(", "who:", "\xff",
		"a ! b", strings.Repeat("(", 40), "--a", "- - a", "status:[* TO *]", "who:(", "@", "@a:", "x:y:z",
		"who:vera@example.com", "a@b@c", "-@a:7", "-status:409", "@n:1e2", `@n:"7"`, "@n:nan", "@n:0x10",
		strings.Repeat("a ", 201), "status:(1, 2) -status:[1 TO *]",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, q string) {
		c, err := testSchema.Compile(q)
		if err != nil {
			var pe *ParseError
			if !errors.As(err, &pe) {
				t.Fatalf("Compile(%q) = %v, not a ParseError", q, err)
			}
			if pe.Col < 1 || pe.Col > len(q)+1 || pe.Msg == "" {
				t.Fatalf("Compile(%q) error at column %d of %d: %q", q, pe.Col, len(q), pe.Msg)
			}
			return
		}
		if n := strings.Count(c.Where, "?"); n != len(c.Args) {
			t.Fatalf("Compile(%q) = %q with %d placeholders and %d args", q, c.Where, n, len(c.Args))
		}
		// No query text reaches the SQL but through arguments: the
		// clause is built only from the schema's columns and fixed SQL.
		if strings.Contains(c.Where, "\"") || strings.Contains(c.Where, ";") {
			t.Fatalf("Compile(%q) = %q leaks query text", q, c.Where)
		}
	})
}
