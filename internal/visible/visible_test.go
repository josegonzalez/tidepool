package visible

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestText(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":                      "",
		"rm -rf /tmp/x":         "rm -rf /tmp/x",
		"set -e\n\tcd /srv\n":   "set -e\n\tcd /srv\n",
		"a\u202eb":              `a\u202eb`,
		`a\u202eb`:              `a\u005cu202eb`,
		`a\U000E0041b \u12 \x`:  `a\u005cU000E0041b \u12 \x`,
		`printf 'a\nb' \\u202e`: `printf 'a\nb' \\u005cu202e`,
		"\\\u202e":              `\\u202e`,
		"\x1b[2K\r\x00\x7f":     `\u001b[2K\u000d\u0000\u007f`,
		"\u0085\u200b\u200e\u2028\u2066\ufeff\u00ad\u061c\u2060": `\u0085\u200b\u200e\u2028\u2066\ufeff\u00ad\u061c\u2060`,
		"\U000e0041":                     `\U000e0041`,
		"a\xffb\ufffd\xc3":               `a\ufffdb\ufffd\ufffd`,
		"\u3164\u115f\u2800\uffa0\u034f": `\u3164\u115f\u2800\uffa0\u034f`,
		"a\u200db\u200cc":                `a\u200db\u200cc`,
		// Ordinary text stays.
		"می\u200cخواهم":                         "می\u200cخواهم",
		"مُ\u200cم \u0600":                      "مُ\u200cم \u0600",
		"क्\u200dष ന്\u200d ශ්\u200dරී":         "क्\u200dष ന്\u200d ශ්\u200dරී",
		"👩\u200d💻 👩🏽\u200d💻 🏳\ufe0f\u200d🌈":     "👩\u200d💻 👩🏽\u200d💻 🏳\ufe0f\u200d🌈",
		"❤\ufe0f 1\ufe0f\u20e3 ℹ\ufe0f":         "❤\ufe0f 1\ufe0f\u20e3 ℹ\ufe0f",
		"葛\U000e0100城":                          "葛\U000e0100城",
		"ᠠ\u180b":                               "ᠠ\u180b",
		"عَ\u200dب ক্\u200cষ ᠠ\u200dᠪ":          "عَ\u200dب ক্\u200cষ ᠠ\u200dᠪ",
		"C’est\u00a0ici\u3000日本 שלום é e\u0301": "C’est\u00a0ici\u3000日本 שלום é e\u0301",
		// Nothing is joined to a digit or a punctuation mark.
		"١\u200d.txt ،\u200c १\u200d ۔\u200d":    `١\u200d.txt ،\u200c १\u200d ۔\u200d`,
		"\u1810\u200d \u1810\u180b \u0301\u200d": "\u1810" + `\u200d ` + "\u1810" + `\u180b ` + "\u0301" + `\u200d`,
		// But only one, and only where it belongs.
		"می\u200c\u200cخ":       "می\u200c" + `\u200cخ`,
		"❤\ufe0f\ufe0f a\ufe0f": "❤\ufe0f" + `\ufe0f a\ufe0f`,
		"👩\u200drm":             `👩\u200drm`,
		// Blank space can't push the rest out of sight.
		strings.Repeat(" ", 18) + "x":       strings.Repeat(" ", 16) + `\u0020\u0020x`,
		"a" + strings.Repeat("\n", 6) + "b": "a\n\n\n\n" + `\u000a\u000ab`,
		// An accent on nothing doesn't start the count again.
		"a\n\n\n\n\u0301\n\u20dd\nb":               "a\n\n\n\n\u0301" + `\u000a` + "\u20dd" + `\u000ab`,
		"e\u0301" + strings.Repeat(" e\u0301", 20): "e\u0301" + strings.Repeat(" e\u0301", 20),
		"a\n\n\n\n \nb":                            "a\n\n\n\n" + `\u0020\u000ab`,
	} {
		if got := Text(in); got != want {
			t.Errorf("Text(%+q) = %+q, want %+q", in, got, want)
		}
	}
}

func TestOtherForms(t *testing.T) {
	t.Parallel()
	if got, want := Text(Lines("a\r\nb\rc")), "a\nb"+`\u000dc`; got != want {
		t.Errorf("Lines = %q, want %q", got, want)
	}
	const in = "a\n\tb \\u202e \u202e \"q\" \U000e0041"
	if got, want := Line(in), `a\u000a\u0009b \u005cu202e \u202e "q" \U000e0041`; got != want {
		t.Errorf("Line = %s, want %s", got, want)
	}
	if got, want := Quote(in), `"a\n\tb \\u202e \u202e \"q\" \U000e0041"`; got != want {
		t.Errorf("Quote = %s, want %s", got, want)
	}
	doc, err := json.MarshalIndent(map[string]string{"command": in + "\x1b" + strings.Repeat(" ", 40)}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got := JSON(string(doc))
	if want := `\n\tb \\u202e \u202e \"q\" \udb40\udc41\u001b`; !strings.Contains(got, want) {
		t.Errorf("JSON = %s, want %s in it", got, want)
	}
	var back map[string]string
	if err := json.Unmarshal([]byte(got), &back); err != nil || back["command"] != in+"\x1b"+strings.Repeat(" ", 40) {
		t.Errorf("JSON is another document: %q, %v", back, err)
	}
}

func TestQuoteCut(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		in    string
		limit int
		want  string
	}{
		{"it's \"x\"", 12, `"it's \"x\""`},
		{"éaé", 7, `"éaé"`},
		{"éaéééé", 9, `"éa"...`},
		{"\u202e", 7, `""...`},
		// What stays is measured as it shows: a joiner is three bytes in a
		// word and an escape elsewhere, as spaces after the 16th are.
		{"می\u200cخو", 13, "\"می\u200cخو\""},
		{"می\u200cخو", 12, "\"می\u200c\"..."},
		{"a\u200cb\u200c", 12, `"a\u200c"...`},
		{strings.Repeat(" ", 18), 27, `"` + strings.Repeat(" ", 16) + `\u0020"...`},
	} {
		if got := QuoteCut(c.in, c.limit); got != c.want || len(got) > c.limit {
			t.Errorf("QuoteCut(%+q, %d) = %+q, want %+q", c.in, c.limit, got, c.want)
		}
	}
}

// TestName: names that differ in spaces alone don't look the same on a page.
func TestName(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":                 "",
		"ops team":         "ops team",
		"ops  team":        `ops \u0020team`,
		" ops ":            `\u0020ops\u0020`,
		"a\tb\nc\u200b":    `a\u0009b\u000ac\u200b`,
		`a\u0020b`:         `a\u005cu0020b`,
		"می\u200cخواهم یک": "می\u200cخواهم یک",
	} {
		if got := Name(in); got != want {
			t.Errorf("Name(%+q) = %+q, want %+q", in, got, want)
		}
	}
}

var escapes = regexp.MustCompile(`\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8})`)

// decode undoes Text and Line.
func decode(s string) string {
	return escapes.ReplaceAllStringFunc(s, func(e string) string {
		n, _ := strconv.ParseInt(e[2:], 16, 32)
		return string(rune(n))
	})
}

// TestNothingIsLost: what is shown says exactly what was sent, whatever it
// is, so no two texts look the same but for what the tests above let by.
func TestNothingIsLost(t *testing.T) {
	t.Parallel()
	pieces := []string{"\\", "u", "U", "0", "202e", "0000202e", "x", " ", "\n", "\t", "\"", "\u202e", "\u200c", "\u200d", "\ufe0f", "م", "👩", "葛", "\U000e0100",
		"\U000e0041", "\ufffd", "\x1b", "ᠠ", "\u20e3", "क", "\u0301"}
	r := rand.New(rand.NewPCG(4, 39)) //nolint:gosec // Any texts do.
	for range 3000 {
		var b strings.Builder
		for range r.IntN(12) {
			b.WriteString(pieces[r.IntN(len(pieces))])
		}
		s := b.String()
		if got := decode(Text(s)); got != s {
			t.Fatalf("Text(%+q) = %+q, which reads as %+q", s, Text(s), got)
		}
		if got := decode(Line(s)); got != s || strings.ContainsAny(Line(s), "\n\t\x1b") {
			t.Fatalf("Line(%+q) = %+q, which reads as %+q", s, Line(s), got)
		}
		if got := decode(Name(s)); got != s || strings.Contains(Name(s), "  ") {
			t.Fatalf("Name(%+q) = %+q, which reads as %+q", s, Name(s), got)
		}
		if got, err := strconv.Unquote(Quote(s)); err != nil || got != s {
			t.Fatalf("Quote(%+q) = %+q, which reads as %+q, %v", s, Quote(s), got, err)
		}
	}
}

// ignorable is what shows nothing by Unicode 13's own data, not Go's: its
// Default_Ignorable_Code_Point, control and format characters and line and
// paragraph separators, less the Prepended_Concatenation_Mark, which are
// drawn. Perl printed it.
var ignorable = [][2]rune{
	{0x0000, 0x001f},
	{0x007f, 0x009f},
	{0x00ad, 0x00ad},
	{0x034f, 0x034f},
	{0x061c, 0x061c},
	{0x115f, 0x1160},
	{0x17b4, 0x17b5},
	{0x180b, 0x180e},
	{0x200b, 0x200f},
	{0x2028, 0x202e},
	{0x2060, 0x206f},
	{0x3164, 0x3164},
	{0xfe00, 0xfe0f},
	{0xfeff, 0xfeff},
	{0xffa0, 0xffa0},
	{0xfff0, 0xfffb},
	{0x13430, 0x13438},
	{0x1bca0, 0x1bca3},
	{0x1d173, 0x1d17a},
	{0xe0000, 0xe0fff},
}

func TestEveryHiddenCharacter(t *testing.T) {
	t.Parallel()
	n := 0
	for _, rs := range append(ignorable, [2]rune{0x2800, 0x2800}, [2]rune{0xfffd, 0xfffd}) {
		for r := rs[0]; r <= rs[1]; r++ {
			n++
			if r == '\t' || r == '\n' {
				continue
			}
			want := fmt.Sprintf(`a\u%04xb`, r)
			if r > 0xffff {
				want = fmt.Sprintf(`a\U%08xb`, r)
			}
			if got := Text("a" + string(r) + "b"); got != want {
				t.Fatalf("%U shows as %+q, want %+q", r, got, want)
			}
		}
	}
	if n != 4254 {
		t.Errorf("%d characters", n)
	}
}

func TestParts(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ in, want []string }{
		{[]string{"rm ", "a\u202e", "gpj"}, []string{"rm ", `a\u202e`, "gpj"}},
		{[]string{"", `x\u20`, "2e", ""}, []string{"", `x\u005cu20`, "2e", ""}},
		{[]string{"می", "\u200cخ", "a\u200c"}, []string{"می", "\u200cخ", `a\u200c`}},
		{[]string{}, []string{}},
	} {
		if got := Parts(c.in); !slices.Equal(got, c.want) {
			t.Errorf("Parts(%+q) = %+q, want %+q", c.in, got, c.want)
		}
	}
}

func TestCut(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		in    string
		limit int
		want  string
	}{{"make test", 9, "make test"}, {"make test", 8, "make tes..."}, {"aéé", 4, "aé..."}, {"é", 1, "..."}, {"a \tb", 3, "a \t..."}, {"\u202e\u202e", 3, "\u202e..."}} {
		if got := Cut(c.in, c.limit); got != c.want {
			t.Errorf("Cut(%q, %d) = %q, want %q", c.in, c.limit, got, c.want)
		}
	}
}

func TestRest(t *testing.T) {
	t.Parallel()
	in := "Reason: " + Quote("a\u202e\n") + "\n  \u200b\U000e0041" + strings.Repeat(" ", 36) + "| می\u200cخ\x1b"
	if got, want := Rest(in), `Reason: "a\u202e\n"`+"\n  "+`\u200b\U000e0041`+strings.Repeat(" ", 36)+"| می\u200cخ"+`\u001b`; got != want {
		t.Errorf("Rest = %+q, want %+q", got, want)
	}
}
