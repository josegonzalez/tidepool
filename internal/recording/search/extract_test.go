package search

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// cast builds an asciicast from events, each [time, code, data].
func cast(events ...[3]any) string {
	var sb strings.Builder
	sb.WriteString(`{"version":2,"width":80,"height":24}` + "\n")
	for _, e := range events {
		b, _ := json.Marshal(e[:])
		sb.Write(b)
		sb.WriteByte('\n')
	}
	return sb.String()
}

func texts(cs []Chunk) string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Text)
	}
	return strings.Join(out, "|")
}

func TestExtractOutput(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		data []string
		want string
	}{
		{"plain", []string{"hello world\r\n"}, "hello world"},
		{"sgr", []string{"\x1b[1;32mok\x1b[0m done\r\n"}, "ok done"},
		{"split escape", []string{"a\x1b[3", "1mb\r\n"}, "ab"},
		{"cursor moves are spaces", []string{"one\x1b[10Gtwo\x1b[2;5Hthree\n"}, "one two three"},
		{"osc title", []string{"\x1b]0;user@host: ~\x07prompt$ \n"}, "prompt$"},
		{"osc with st", []string{"\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\\n"}, "link"},
		{"dcs", []string{"\x1bPq#0;2;0;0;0\x1b\\after\n"}, "after"},
		{"string esc other", []string{"\x1b]0;t\x1b[1mx\n"}, "x"},
		{"charset", []string{"\x1b(Bx\x1b)0y\x1b=z\n"}, "xyz"},
		{"double esc", []string{"\x1b\x1b[1mx\n"}, "x"},
		{"c1 csi and osc", []string{"a\u009b1mb\u009d0;t\u009cc\u0085d\n"}, "abcd"},
		{"backspace", []string{"abc\b\bx\n", "\b\n"}, "ax"},
		{"carriage return redraws", []string{"10%\r50%\r100%\r\n"}, "10%\n50%\n100%"},
		{"runs collapse", []string{"same\nsame\nsame\nother\nsame\n"}, "same\nother\nsame"},
		{"tabs and spaces", []string{"a\t\tb   c  \n\n\n"}, "a b c"},
		{"bell and nul", []string{"a\x07\x00b\n"}, "ab"},
		{"endless csi", []string{"a\x1b[" + strings.Repeat("1", 80) + "mb\n"}, "ab"},
		{"csi esc", []string{"a\x1b[1\x1b[mb\n"}, "ab"},
		{"no final newline", []string{"tail"}, "tail"},
		{"utf8", []string{"héllo wörld 日本\n"}, "héllo wörld 日本"},
	} {
		var evs [][3]any
		for i, d := range tc.data {
			evs = append(evs, [3]any{float64(i), "o", d})
		}
		got, err := Extract(strings.NewReader(cast(evs...)), false, "")
		if err != nil {
			t.Fatal(err)
		}
		if s := texts(got.Output); s != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, s, tc.want)
		}
	}
}

func TestExtractInput(t *testing.T) {
	t.Parallel()
	c := cast(
		[3]any{1.0, "i", "ls -la\r"},
		[3]any{2.0, "i", "gti\x7f\x7fit status\r"},
		[3]any{3.0, "i", "secret\x15echo ok\r"},
		[3]any{4.0, "i", "rm -rf build\x17dist\r"},
		[3]any{5.0, "i", "oops\x03"},
		[3]any{6.0, "i", "\x1b[Ahistory\x1bOA\x1bx\tz\x17\x17\r"},
		[3]any{7.0, "i", "word\x17\r\n"},
		[3]any{8.0, "o", "output only\n"},
		[3]any{9.0, "x", "unknown code\n"},
	)
	got, err := Extract(strings.NewReader(c), true, "  make   test ")
	if err != nil {
		t.Fatal(err)
	}
	if s := texts(got.Commands); s != "make test\nls -la\ngit status\necho ok\nrm -rf dist" {
		t.Errorf("commands %q", s)
	}
	if got.Commands[0].At != 0 || texts(got.Output) != "output only" {
		t.Errorf("text %+v", got)
	}
	// Without input capture, keystrokes aren't read.
	got, _ = Extract(strings.NewReader(c), false, "")
	if len(got.Commands) != 0 {
		t.Errorf("commands without capture %+v", got.Commands)
	}
}

func TestExtractSkipsBadLines(t *testing.T) {
	t.Parallel()
	long := `[1, "o", "` + strings.Repeat("x", 1<<20) + `"]`
	in := `{"version":2}` + "\n" + "not json\n" + `[1, "o"]` + "\n" + `["a", "o", "x"]` + "\n" + `[1, 2, "x"]` + "\n" +
		`[1, "o", 3]` + "\n" + long + "\n" + `[2.5, "o", "kept\n"]` + "\r\n"
	got, err := Extract(strings.NewReader(in), true, "")
	if err != nil {
		t.Fatal(err)
	}
	if texts(got.Output) != "kept" || got.Output[0].At != 2.5 {
		t.Errorf("output %+v", got.Output)
	}
	if _, err := Extract(iotest.ErrReader(errors.New("boom")), false, ""); err == nil {
		t.Error("a read error was dropped")
	}
	got, err = Extract(strings.NewReader(""), false, "")
	if err != nil || len(got.Output) != 0 {
		t.Errorf("empty %+v %v", got, err)
	}
}

func TestExtractChunksAndCaps(t *testing.T) {
	t.Parallel()
	var evs [][3]any
	for i := range 3000 {
		evs = append(evs, [3]any{float64(i), "o", fmt.Sprintf("line %d %s\n", i, strings.Repeat("y", 400))})
	}
	got, err := Extract(strings.NewReader(cast(evs...)), false, "")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Truncated || got.OutputBytes > MaxOutput || got.OutputBytes < MaxOutput-500 {
		t.Errorf("truncated %v, %d bytes", got.Truncated, got.OutputBytes)
	}
	if len(got.Output) < 400 || got.Output[1].At <= got.Output[0].At {
		t.Errorf("%d chunks, times %v %v", len(got.Output), got.Output[0].At, got.Output[1].At)
	}
	for _, c := range got.Output[:len(got.Output)-1] {
		if len(c.Text) >= outputChunk || len(c.Text) < outputChunk-500 {
			t.Fatalf("a chunk of %d bytes", len(c.Text))
		}
	}
	// A very long line keeps its first maxLine runes, split in pieces
	// that each fit a chunk.
	got, _ = Extract(strings.NewReader(cast([3]any{0.0, "o", strings.Repeat("z", maxLine*2) + "\n"},
		[3]any{0.0, "i", strings.Repeat("k", maxLine*2) + "\r"})), true, "")
	if n := len(texts(got.Output)) - len(got.Output) + 1; n != maxLine || len(got.Output) != 3 {
		t.Errorf("long output line %d bytes in %d chunks", n, len(got.Output))
	}
	if n := len(texts(got.Commands)) - len(got.Commands) + 1; n != maxLine || len(got.Commands) != 9 {
		t.Errorf("long command line %d bytes in %d chunks", n, len(got.Commands))
	}
}

func TestSplitAt(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		s    string
		n    int
		want int
	}{
		{"abcdefgh ij", 10, 8},
		{"ab cdefghij", 10, 10},
		{"abcdefghié", 10, 9},
	} {
		if got := splitAt(tc.s, tc.n); got != tc.want {
			t.Errorf("splitAt(%q, %d) = %d, want %d", tc.s, tc.n, got, tc.want)
		}
	}
}

func TestExtractStopsAtTheCaps(t *testing.T) {
	t.Parallel()
	var evs [][3]any
	for i := range 3000 {
		evs = append(evs, [3]any{float64(i), "o", fmt.Sprintf("line %d %s\n", i, strings.Repeat("y", 400))})
	}
	// What follows the caps isn't read, so its error doesn't come back.
	r := io.MultiReader(strings.NewReader(cast(evs...)+"\n"), iotest.ErrReader(errors.New("boom")))
	got, err := Extract(r, false, "")
	if err != nil || !got.Truncated {
		t.Errorf("truncated %v, err %v", got.Truncated, err)
	}
	// With input captured, it reads on for the commands.
	r = io.MultiReader(strings.NewReader(cast(evs...)+"\n"), iotest.ErrReader(errors.New("boom")))
	if _, err := Extract(r, true, ""); err == nil {
		t.Error("stopped before the commands were full")
	}
}

func TestExtractCommandLine(t *testing.T) {
	t.Parallel()
	got, err := Extract(strings.NewReader(cast([3]any{1.0, "o", "plain\r\n"})), false,
		"deploy \x02rm -rf prod\x03 \x1b]52;c;cm0gLXJmIH4K\x07\x1b[1mnow\x1b[0m\r\nthen\tdone")
	if err != nil {
		t.Fatal(err)
	}
	if c := texts(got.Commands); c != "deploy rm -rf prod ]52;c;cm0gLXJmIH4K [1mnow [0m then done" {
		t.Errorf("command %+q", c)
	}
	got, _ = Extract(strings.NewReader(""), false, " \x1b\x07 ")
	if len(got.Commands) != 0 {
		t.Errorf("empty command %+v", got.Commands)
	}
}

func TestKeyboardWordEraseAfterAWideSpace(t *testing.T) {
	t.Parallel()
	got, err := Extract(strings.NewReader(cast([3]any{1.0, "i", "git\u3000commmit\x17status\r"})), true, "")
	if err != nil {
		t.Fatal(err)
	}
	if c := texts(got.Commands); c != "git status" {
		t.Errorf("commands %+q", c)
	}
}

func TestChunkerLimit(t *testing.T) {
	t.Parallel()
	c := newChunker(8, 1<<30)
	for i := range maxChunks + 5 {
		c.line(0, fmt.Sprintf("%07d", i))
	}
	if got := c.done(); len(got) != maxChunks || !c.full {
		t.Errorf("%d chunks, full %v", len(got), c.full)
	}
}
