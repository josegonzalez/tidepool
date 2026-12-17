package query

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

type tokenKind int

const (
	tkEOF tokenKind = iota
	tkIdent
	tkString
	tkColon
	tkAt
	tkLParen
	tkRParen
	tkLBracket
	tkRBracket
	tkLBrace
	tkRBrace
	tkComma
	tkGt
	tkGte
	tkLt
	tkLte
)

// punct are the one-character tokens.
var punct = map[byte]tokenKind{
	':': tkColon, '@': tkAt, '(': tkLParen, ')': tkRParen, '[': tkLBracket, ']': tkRBracket,
	'{': tkLBrace, '}': tkRBrace, ',': tkComma,
}

var kindNames = map[tokenKind]string{
	tkEOF: "the end of the query", tkColon: ":", tkAt: "@", tkLParen: "(", tkRParen: ")",
	tkLBracket: "[", tkRBracket: "]", tkLBrace: "{", tkRBrace: "}", tkComma: ",",
	tkGt: ">", tkGte: ">=", tkLt: "<", tkLte: "<=",
}

// token is one lexer output. For words and strings, text holds the value
// (a quoted string's escapes resolved, a word's kept as written). col is
// the 1-based byte column the token starts at.
type token struct {
	kind tokenKind
	text string
	col  int
}

// describe names t in an error message.
func (t token) describe() string {
	if t.kind == tkIdent || t.kind == tkString {
		return fmt.Sprintf("%q", t.text)
	}
	if t.kind == tkEOF {
		return kindNames[t.kind]
	}
	return "'" + kindNames[t.kind] + "'"
}

// tokenize splits input into tokens, skipping whitespace between them. A
// word is a run of ASCII letters, digits and `_.-*?/+` (and `@` after
// its first character, so an address is one word), the escapes `\*`,
// `\?` and `\\` (kept as written, so the parser can tell a wildcard from
// a literal), and non-ASCII letters, digits and combining marks. Any other
// character outside a quoted string is punctuation or an error.
func tokenize(input string) ([]token, error) {
	var toks []token
	i := 0
	for i < len(input) {
		c := input[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}
		col := i + 1
		if k, ok := punct[c]; ok {
			toks = append(toks, token{kind: k, col: col})
			i++
			continue
		}
		switch c {
		case '>', '<':
			k := map[byte]tokenKind{'>': tkGt, '<': tkLt}[c]
			if i+1 < len(input) && input[i+1] == '=' {
				k = map[byte]tokenKind{'>': tkGte, '<': tkLte}[c]
				i++
			}
			toks = append(toks, token{kind: k, col: col})
			i++
			continue
		case '"':
			t, next, err := lexString(input, i)
			if err != nil {
				return nil, err
			}
			toks = append(toks, t)
			i = next
			continue
		}
		t, next, err := lexWord(input, i)
		if err != nil {
			return nil, err
		}
		toks = append(toks, t)
		i = next
	}
	return append(toks, token{kind: tkEOF, col: len(input) + 1}), nil
}

// lexString reads the quoted string starting at input[start], where `\"`
// is a quote and `\\` a backslash, returning its token and the index after
// it.
func lexString(input string, start int) (token, int, error) {
	var sb strings.Builder
	for i := start + 1; i < len(input); i++ {
		switch c := input[i]; {
		case c == '\\' && i+1 < len(input) && (input[i+1] == '"' || input[i+1] == '\\'):
			sb.WriteByte(input[i+1])
			i++
		case c == '"':
			if !utf8.ValidString(input[start : i+1]) {
				return token{}, 0, &ParseError{Col: start + 1, Msg: "invalid UTF-8"}
			}
			return token{kind: tkString, text: sb.String(), col: start + 1}, i + 1, nil
		default:
			sb.WriteByte(c)
		}
	}
	return token{}, 0, &ParseError{Col: start + 1, Msg: "unclosed quoted string"}
}

// lexWord reads the bare word starting at input[start].
func lexWord(input string, start int) (token, int, error) {
	i := start
	// afterBase: the last rune was a letter, digit or mark, which a mark
	// or joiner may follow.
	afterBase := false
word:
	for i < len(input) {
		if c := input[i]; c < utf8.RuneSelf {
			if c == '\\' {
				if i+1 < len(input) && isWordEscape(input[i+1]) {
					afterBase = false
					i += 2
					continue
				}
				return token{}, 0, &ParseError{Col: i + 1, Msg: `a backslash outside quotes must be followed by *, ? or \`}
			}
			// An @ inside a word is part of it (vera@example.com); only
			// at the start of a term does it begin a path.
			if !isIdentByte(c) && (c != '@' || i == start || (i == start+1 && input[start] == '-')) {
				break
			}
			afterBase = isASCIIAlnum(c)
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(input[i:])
		switch wordRuneKind(r) {
		case wordBase:
			afterBase = true
		case wordMark:
			if !afterBase {
				break word
			}
		case wordJoiner:
			if !afterBase {
				break word
			}
			afterBase = false
		default:
			break word
		}
		i += size
	}
	if i == start {
		r, size := utf8.DecodeRuneInString(input[i:])
		if r == utf8.RuneError && size == 1 {
			return token{}, 0, &ParseError{Col: start + 1, Msg: "invalid UTF-8"}
		}
		return token{}, 0, &ParseError{Col: start + 1, Msg: fmt.Sprintf("unexpected character %q", r)}
	}
	return token{kind: tkIdent, text: input[start:i], col: start + 1}, i, nil
}

func isWordEscape(c byte) bool { return c == '*' || c == '?' || c == '\\' }

type wordRune int

const (
	wordNone wordRune = iota
	// wordBase starts or continues a word: a letter, or a decimal digit
	// in any script.
	wordBase
	// wordMark is a combining mark other than a variation selector, so a
	// decomposed "é" stays in its word. It only follows a letter, digit
	// or mark.
	wordMark
	// wordJoiner is ZERO WIDTH NON-JOINER or ZERO WIDTH JOINER. It only
	// follows a letter, digit or mark.
	wordJoiner
)

// wordRuneKind classifies a non-ASCII rune for bare words.
func wordRuneKind(r rune) wordRune {
	switch {
	case unicode.IsLetter(r) || unicode.Is(unicode.Nd, r):
		return wordBase
	case r == '\u200c' || r == '\u200d':
		return wordJoiner
	case (unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r)) && !unicode.Is(unicode.Variation_Selector, r):
		return wordMark
	}
	return wordNone
}

func isASCIIAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func isIdentByte(c byte) bool {
	return isASCIIAlnum(c) || strings.IndexByte("_.-*?/+", c) >= 0
}
