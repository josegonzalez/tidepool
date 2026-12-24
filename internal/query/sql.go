package query

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Kind is how a field compares.
type Kind int

const (
	// Text fields compare as text, ignoring ASCII case.
	Text Kind = iota
	// Number fields compare as numbers and take ranges.
	Number
	// FullText fields search an FTS5 index: Column is SQL with one ?
	// placeholder, which takes the FTS5 MATCH expression, and Match is
	// the FTS5 column filter, or "" for every column.
	FullText
)

// Field maps a query field to a column.
type Field struct {
	// Column is the SQL expression the field reads. It comes from code,
	// never from a query.
	Column string
	Kind   Kind
	// Aliases maps other spellings of a text value, lowercase, to the
	// stored value, such as failed to failure.
	Aliases map[string]string
	// Match is a FullText field's FTS5 column filter.
	Match string
}

// Schema describes the table a query compiles for.
type Schema struct {
	// Fields are the query's field names, lowercase.
	Fields map[string]Field
	// FreeText are the columns free text looks in.
	FreeText []string
	// FreeMatch, when set, makes free text search an FTS5 index instead:
	// SQL with one ? placeholder, which takes the MATCH expression, with
	// FreeMatchColumns as its column filter ("" for every column).
	FreeMatch        string
	FreeMatchColumns string
	// JSON is the column of JSON that @ paths read, or "" when the table
	// has none.
	JSON string
}

// Compiled is a WHERE clause, without the keyword, and the arguments its
// placeholders take, in order. Every value from the query is an argument.
type Compiled struct {
	Where string
	Args  []any
}

// Compile parses q and compiles it for s. An empty query compiles to
// "1", which matches every row.
func (s Schema) Compile(q string) (Compiled, error) {
	n, err := Parse(q)
	if err != nil {
		return Compiled{}, err
	}
	return s.CompileNode(n)
}

// CompileNode compiles a parsed query for s; nil compiles to "1".
func (s Schema) CompileNode(n Node) (Compiled, error) {
	if n == nil {
		return Compiled{Where: "1"}, nil
	}
	c := &compiler{s: s}
	where, err := c.node(n)
	if err != nil {
		return Compiled{}, err
	}
	return Compiled{Where: where, Args: c.args}, nil
}

type compiler struct {
	s    Schema
	args []any
	// prefixes counts the full-text prefix leaves.
	prefixes int
}

func (c *compiler) arg(v ...any) { c.args = append(c.args, v...) }

func (c *compiler) node(n Node) (string, error) {
	switch x := n.(type) {
	case Group:
		parts := make([]string, 0, len(x.Children))
		for _, ch := range x.Children {
			s, err := c.node(ch)
			if err != nil {
				return "", err
			}
			parts = append(parts, s)
		}
		sep := " AND "
		if x.Or {
			sep = " OR "
		}
		s := "(" + strings.Join(parts, sep) + ")"
		if x.Not {
			// A comparison with a NULL column is NULL, and NOT NULL is
			// NULL too, which would drop rows that lack the field from
			// a negation; they count as not matching instead.
			s = "NOT COALESCE(" + s + ", FALSE)"
		}
		return s, nil
	case Leaf:
		return c.leaf(x)
	}
	return "", fmt.Errorf("query: unknown node %T", n)
}

// pathRE is what an @ path may be: dot-separated keys of ASCII letters,
// digits and underscores.
var pathRE = regexp.MustCompile(`^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*$`)

func (c *compiler) leaf(l Leaf) (string, error) {
	switch {
	case (l.Op == OpText || l.Op == OpTextLike) && c.s.FreeMatch != "":
		return c.fullText(l, c.s.FreeMatch, c.s.FreeMatchColumns)
	case l.Op == OpText || l.Op == OpTextLike:
		return c.freeText(l)
	case l.Path != "":
		return c.path(l)
	}
	f, ok := c.s.Fields[l.Field]
	if !ok {
		return "", &ParseError{Col: l.Col, Msg: fmt.Sprintf("unknown field %q; the fields are %s", l.Field, c.fieldList())}
	}
	switch f.Kind {
	case Number:
		return c.number(l, f.Column)
	case FullText:
		return c.fullText(l, f.Column, f.Match)
	}
	return c.text(l, f)
}

func (c *compiler) fieldList() string {
	names := make([]string, 0, len(c.s.Fields))
	for k := range c.s.Fields {
		names = append(names, k)
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

func (c *compiler) freeText(l Leaf) (string, error) {
	if len(c.s.FreeText) == 0 {
		return "", &ParseError{Col: l.Col, Msg: "free text isn't supported here; use field:value"}
	}
	pat := l.Value
	if l.Op == OpText {
		pat = "%" + EscapeLike(l.Value) + "%"
	}
	parts := make([]string, len(c.s.FreeText))
	for i, col := range c.s.FreeText {
		parts[i] = "COALESCE(" + col + ", '') LIKE ? ESCAPE '\\'"
		c.arg(pat)
	}
	return "(" + strings.Join(parts, " OR ") + ")", nil
}

// alias returns the stored spelling of a text value.
func alias(f Field, v string) string {
	if a, ok := f.Aliases[strings.ToLower(v)]; ok {
		return a
	}
	return v
}

func (c *compiler) text(l Leaf, f Field) (string, error) {
	safe := "COALESCE(" + f.Column + ", '')"
	switch l.Op {
	case OpEq:
		c.arg(alias(f, l.Value))
		return safe + " = ? COLLATE NOCASE", nil
	case OpIn:
		for _, v := range l.Values {
			c.arg(alias(f, v.Text))
		}
		return safe + " COLLATE NOCASE IN (" + placeholders(len(l.Values)) + ")", nil
	case OpExists:
		return safe + " != ''", nil
	case OpPrefix, OpLike:
		c.arg(likeOf(l))
		return safe + " LIKE ? ESCAPE '\\'", nil
	}
	return "", &ParseError{Col: l.Col, Msg: fmt.Sprintf("%s is a text field; >, <, >=, <= and ranges need a number field", l.Field)}
}

// likeOf is the LIKE pattern of a prefix or pattern leaf.
func likeOf(l Leaf) string {
	if l.Op == OpPrefix {
		return EscapeLike(l.Value) + "%"
	}
	return l.Value
}

// compareOps are the SQL operators of the comparisons.
var compareOps = map[Op]string{OpGt: " > ?", OpGte: " >= ?", OpLt: " < ?", OpLte: " <= ?"}

func (c *compiler) number(l Leaf, col string) (string, error) {
	switch l.Op {
	case OpExists:
		return col + " IS NOT NULL", nil
	case OpPrefix, OpLike:
		c.arg(likeOf(l))
		return "COALESCE(CAST(" + col + " AS TEXT), '') LIKE ? ESCAPE '\\'", nil
	case OpIn:
		for _, v := range l.Values {
			n, err := number(l, v.Text)
			if err != nil {
				return "", err
			}
			c.arg(n)
		}
		return col + " IN (" + placeholders(len(l.Values)) + ")", nil
	}
	n, err := number(l, l.Value)
	if err != nil {
		return "", err
	}
	c.arg(n)
	if l.Op == OpEq {
		return col + " = ?", nil
	}
	return col + compareOps[l.Op], nil
}

func number(l Leaf, v string) (any, error) {
	n, ok := plainNumber(v)
	if !ok {
		return nil, &ParseError{Col: l.Col, Msg: fmt.Sprintf("%s takes a number, not %q", l.Field, v)}
	}
	return n, nil
}

// decimalRE is a plain decimal number: no hex, nan, inf or underscores.
var decimalRE = regexp.MustCompile(`^[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?$`)

// plainNumber reads v as an int64, or else a float64, when it is a plain
// decimal number, as Logpond coerces bare values.
func plainNumber(v string) (any, bool) {
	if !decimalRE.MatchString(v) {
		return nil, false
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		return n, true
	}
	f, err := strconv.ParseFloat(v, 64)
	return f, err == nil
}

// path compiles an @ leaf over the JSON column. Bare values that are plain
// decimal numbers compare as numbers; quoted values and others compare as
// text, ignoring ASCII case.
func (c *compiler) path(l Leaf) (string, error) {
	if c.s.JSON == "" {
		return "", &ParseError{Col: l.Col, Msg: "@ paths aren't supported here"}
	}
	if !pathRE.MatchString(l.Path) {
		return "", &ParseError{Col: l.Col, Msg: fmt.Sprintf("@%s is not a key path; use letters, digits and _ separated by dots", l.Path)}
	}
	expr := "json_extract(" + c.s.JSON + ", ?)"
	c.arg("$." + l.Path)
	value := func(v Value) (any, string) {
		if !v.Quoted {
			if n, ok := plainNumber(v.Text); ok {
				return n, ""
			}
		}
		return v.Text, " COLLATE NOCASE"
	}
	switch l.Op {
	case OpExists:
		return expr + " IS NOT NULL", nil
	case OpEq:
		v, nocase := value(Value{Text: l.Value, Quoted: l.Quoted})
		c.arg(v)
		return expr + " = ?" + nocase, nil
	case OpIn:
		for _, s := range l.Values {
			v, _ := value(s)
			c.arg(v)
		}
		return expr + " COLLATE NOCASE IN (" + placeholders(len(l.Values)) + ")", nil
	case OpPrefix, OpLike:
		c.arg(likeOf(l))
		return "COALESCE(CAST(" + expr + " AS TEXT), '') LIKE ? ESCAPE '\\'", nil
	}
	v, _ := value(Value{Text: l.Value, Quoted: l.Quoted})
	c.arg(v)
	return expr + compareOps[l.Op], nil
}

func placeholders(n int) string {
	return "?" + strings.Repeat(", ?", n-1)
}
