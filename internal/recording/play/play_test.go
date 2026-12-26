package play

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"golang.org/x/sys/unix"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/directsession"
	"github.com/josegonzalez/tidepool/internal/recording/castfile"
)

// TestScreenLeavesOut: nothing that acts beyond the screen, that a terminal
// answers or that isn't known gets through, and the text around it does.
func TestScreenLeavesOut(t *testing.T) {
	t.Parallel()
	for name, in := range map[string]string{
		"title":                    "\x1b]0;owned\x07",
		"title ended by ST":        "\x1b]2;owned\x1b\\",
		"title ended by C1 ST":     "\x1b]2;owned\u009c",
		"title of screen":          "\x1bkowned\x1b\\",
		"C1 OSC":                   "\u009d2;owned\x07",
		"clipboard write":          "\x1b]52;c;b3duZWQ=\x07",
		"clipboard query":          "\x1b]52;c;?\x07",
		"palette":                  "\x1b]4;1;rgb:00/00/00\x07",
		"color query":              "\x1b]11;?\x1b\\",
		"notification":             "\x1b]9;owned\x07\x1b]777;notify;a;b\x07",
		"working folder":           "\x1b]7;file:///tmp\x07",
		"iTerm2 file":              "\x1b]1337;File=name=eA==;inline=0:AAAA\x07",
		"DCS query":                "\x1bP$qm\x1b\\",
		"terminfo query":           "\x1bP+q544e\x1b\\",
		"tmux passthrough":         "\x1bPtmux;\x1b\x1b]0;owned\x07\x1b\\",
		"BEL doesn't end a DCS":    "\x1bPq\x07owned\x1b\\",
		"kitty image":              "\x1b_Ga=T,f=100,t=f;L2V0Yy9wYXNzd2Q=\x1b\\",
		"PM and SOS":               "\x1b^owned\x1b\\\x1bXowned\x1b\\",
		"device attributes":        "\x1b[c\x1b[>c\x1b[=c\x1b[0c\x1bZ\u009a",
		"C1 CSI query":             "\u009b6n",
		"status and cursor report": "\x1b[5n\x1b[6n\x1b[?6n\x1b[?15n",
		"mode query":               "\x1b[?2026$p\x1b[4$p",
		"terminal parameters":      "\x1b[x\x1b[1x",
		"checksum":                 "\x1b[1;1;1;1;1;1*y",
		"enquiry and bell":         "\x05\x07",
		"window operations":        "\x1b[8;1;1t\x1b[21t\x1b[14t\x1b[2t\x1b[22;0t",
		"printing":                 "\x1b[i\x1b[5i\x1b[4i\x1b[?5i",
		"scrollback":               "\x1b[3J\x1b[03J",
		"erasing two at once":      "\x1b[0;3J",
		"mouse":                    "\x1b[?1000h\x1b[?1002h\x1b[?1003h\x1b[?1006h\x1b[?9h",
		"focus and paste":          "\x1b[?1004h\x1b[?2004h",
		"keys":                     "\x1b=\x1b>\x1b[?1h\x1b[?66h\x1b[>4;2m\x1b[>1u\x1b[=1;1u\x1b[<u\x1b[?u",
		"keyboard lock":            "\x1b[2h\x1b[12l\x1b[20h",
		"other modes":              "\x1b[?5h\x1b[?3h\x1b[?12h\x1b[?69h\x1b[?2026h\x1b[?h",
		"margins":                  "\x1b[1;5s",
		"mouse tracking":           "\x1b[1;1;1;1;5T",
		"cursor style":             "\x1b[5 q",
		"lights":                   "\x1b[1q",
		"tab stops":                "\x1bH\x1b[3g\x1b[?5W",
		"test pattern":             "\x1b#8",
		"character encoding":       "\x1b%G\x1b%@\x1b F\x1b*0\x1b(A\x1bN\x1bO\x1bn",
		"memory lock":              "\x1bl\x1bm",
		"rectangles":               "\x1b[65;1;1;5;5$x",
		"macro":                    "\x1b[1*z",
		"not a number":             "\x1b[<1H\x1b[1:2H\x1b[1?H",
		"a style that isn't one":   "\x1b[1?m\x1b[99999m",
		"a parameter after":        "\x1b[ 1H",
		"cut by CAN":               "\x1b[1\x18\x1b]0;x\x1a",
		"cut by a character":       "\x1b[1\u00e9H",
		"too long":                 "\x1b[" + strings.Repeat("1;", 100) + "m\x1b[" + strings.Repeat(" ", 200) + "q\x1b" + strings.Repeat(" ", 200) + "F",
		"right to left overrides":  "\u202e\u2066\u200f\u2028\ufeff",
		"tags and controls":        "\U000e0041\x00\x01\x7f\u0085",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, terminal := range []bool{true, false} {
				if got := NewScreen(terminal).Write("a" + in + "b"); got != "ab" && (name != "tags and controls" || got != "a\x1bEb") {
					t.Errorf("wrote %q", got)
				}
			}
			tx := NewText()
			if got := tx.Write("a"+in+"b") + tx.End(); got != "ab\n" && strings.ReplaceAll(got, " ", "") != "ab\n" {
				t.Errorf("text %q", got)
			}
			// However the output was split.
			s, got := NewScreen(true), ""
			for _, r := range "a" + in + "b" {
				got += s.Write(string(r))
			}
			if got != NewScreen(true).Write("a"+in+"b") {
				t.Errorf("split, wrote %q", got)
			}
		})
	}
}

func TestScreenWrites(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"plain é 日本 👩\u200d💻 \ue0b0\ta\bb": "plain é 日本 👩\u200d💻 \ue0b0\ta\bb",
		"\U0003fffd":                           "\ufffd",
		"a\r\nb\nc\v\f":                        "a\r\nb\x1bDc\x1bD\x1bD",
		"\x1b[1;31mred\x1b[m\x1b[38:2::1:2:3m": "\x1b[1;31mred\x1b[m\x1b[38:2::1:2:3m",
		"\x1b[H\x1b[2J\x1b[J\x1b[1K":           "\x1b[H\x1b[2J\x1b[J\x1b[1K",
		"\x1b[;5H\x1b[007A\x1b[99999999B":      "\x1b[;5H\x1b[7A\x1b[9999B",
		"\x1b[0A":                              "\x1b[0A",
		"\u009b2C":                             "\x1b[2C",
		"\x1b(0q\x1b)0\x0eq\x0f\x1b(B":         "\x1b(0q\x1b)0\x0eq\x0f\x1b(B",
		"\x1b7\x1b8\x1bM\x1bD\x1bE":            "\x1b7\x1b8\x1bM\x1bD\x1bE",
		"\x1b[s\x1b[u":                         "\x1b[s\x1b[u",
		"\x1b[2;5r\x1b[4h\x1b[4l":              "\x1b[2;5r\x1b[4h\x1b[4l",
		"\x1b[?25;1000;7l":                     "\x1b[?25l\x1b[?7l",
		"\x1b[?6h":                             "\x1b[?6h",
		"\x1b[?1048h\x1b[?1048l":               "\x1b7\x1b8",
		// The alternate screen is entered and left once.
		"\x1b[?1049h\x1b[?47h\x1b[?1047l\x1b[?1049l": "\x1b[?1049h\x1b[?1049l",
		// A link's text stays.
		"\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\": "link",
		"\x1b[1\x1b[2A":            "\x1b[2A",
		"x\x1b[b\x1b[3b\x1b[9999b": "x\x1b[b\x1b[3b\x1b[80b",
	} {
		if got := NewScreen(true).Write(in); got != want {
			t.Errorf("%q wrote %q, want %q", in, got, want)
		}
	}
	if got := NewScreen(false).Write("a\nb\r\n"); got != "a\r\nb\r\n" {
		t.Errorf("without a terminal, wrote %q", got)
	}
}

const undo = "\x0f\x1b(B\x1b)B\x1b[0m\x1b[?7h\x1b[?25h\x1b[4l"

// TestScreenEnd: whatever a recording set is undone, and the next line is a
// new one.
func TestScreenEnd(t *testing.T) {
	t.Parallel()
	const low = undo + "\x1b[?6l\x1b[r\x1b[9999;1H\r\n\x1b[J"
	for in, want := range map[string]string{
		"":                             undo + "\x1b[J",
		"done\r\n":                     undo + "\x1b[J",
		"done\r\n\x1b[0m":              undo + "\x1b[J",
		"$ ":                           undo + "\r\n\x1b[J",
		"\x1b[1;1Hx":                   low,
		"\x1b[?1049h\x1b[1;1Hx":        "\x1b[?1049l" + undo + "\r\n\x1b[J",
		"\x1b[?1049h\x1b[2;3r":         "\x1b[?1049l" + low,
		"a\r\n\x1b]0;never ended":      undo + "\x1b[J",
		"\x1b[?25l\x1b[?7l\x1b[4h\r\n": undo + "\x1b[J",
		// The cursor went up, or lines down, and lines are left below it.
		"a\r\nb\r\n\x1b[2Ax\r\n":      low,
		"a\r\nb\r\n\x1b[Fx\r\n":       low,
		"a\r\nb\r\n\x1bMx\r\n":        low,
		"\x1b7a\r\nb\r\n\x1b8x\r\n":   low,
		"\x1b[sa\r\nb\r\n\x1b[ux\r\n": low,
		"\x1b[?1048ha\r\n\x1b[?1048l": low,
		"a\r\n\x1b[T":                 low,
		"a\r\n\x1b[L":                 low,
		// On the alternate screen that changes nothing on the main one.
		"\x1b[?1049ha\r\n\x1b[A\x1bM\x1b8\x1b[u": "\x1b[?1049l" + undo + "\r\n\x1b[J",
	} {
		s := NewScreen(true)
		s.Write(in)
		if got := s.End(); got != want {
			t.Errorf("%q ended with %q, want %q", in, got, want)
		}
		if got := s.End(); got != undo+"\x1b[J" {
			t.Errorf("%q ended again with %q", in, got)
		}
	}
	// A full and a soft reset reset only the screen.
	if got := NewScreen(true).Write("\x1b[?1049h\x1bc"); got != "\x1b[?1049h\x1b[?1049l"+undo+"\x1b[?6l\x1b[r\x1b[H\x1b[2J" {
		t.Errorf("a reset wrote %q", got)
	}
	if got := NewScreen(true).Write("\x1b[!p"); got != undo+"\x1b7\x1b[?6l\x1b[r\x1b8" {
		t.Errorf("a soft reset wrote %q", got)
	}
}

// harmless is all that Screen may write.
var harmless = regexp.MustCompile(`^(?:[^\x00-\x1f\x7f-\x{9f}]|[\t\x08\r\n\x0e\x0f]|\x1b[78DEM]|\x1b[()][0B]|\x1b\[[0-9;:]*m` +
	`|\x1b\[[0-9]{0,4}[A-GILMPSTXZ@` + "`" + `abde]|\x1b\[[0-9]{0,4}(?:;[0-9]{0,4})?[Hfr]|\x1b\[[0-2]?[JK]|\x1b\[[su]|\x1b\[4[hl]|\x1b\[\?(?:6|7|25|1049)[hl])*$`)

// TestScreenOnlyWritesHarmless feeds it random output made of the pieces of
// sequences.
func TestScreenOnlyWritesHarmless(t *testing.T) {
	t.Parallel()
	rnd := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: test input
	const pieces = "\x1b\x1b\x1b\x1b[[[]P_^Xk\\\x07\x18\u009b\u009c\u009d\u0090?><=!$ *#%()0123456789;;::ABCDEFGHJKLMPSTXZabcdefghilmnpqrstuxyz@`\r\n\t\b\x05\x0e\x0f日\u202e"
	all := []rune(pieces)
	for range 20000 {
		in := make([]rune, 1+rnd.IntN(40))
		for i := range in {
			in[i] = all[rnd.IntN(len(all))]
		}
		s := NewScreen(rnd.IntN(2) == 0)
		if got := s.Write(string(in)); !harmless.MatchString(got) {
			t.Fatalf("%q wrote %q", string(in), got)
		}
		if got := s.End(); !harmless.MatchString(got) {
			t.Fatalf("%q ended with %q", string(in), got)
		}
	}
}

func TestText(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":                             "",
		"a\r\nb\n\nc":                  "a\nb\n\nc\n",
		"10%\r20%\r\n":                 "10%\n20%\n",
		"lx\bs\t-l\n":                  "ls\t-l\n",
		"\b\bx\r\by\n":                 "x\ny\n",
		"\x1b[1mone\x1b[0m\x1b[5Ctwo":  "one two\n",
		"\r\r\nx":                      "\nx\n",
		"a\x1b]0;t\x07\u202eb\u200d\r": "ab\u200d\n",
	} {
		tx := NewText()
		if got := tx.Write(in) + tx.End(); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
	tx := NewText()
	if got := tx.Write(strings.Repeat("x", maxLine+1)); len(got) != maxLine {
		t.Errorf("a long line wrote %d bytes", len(got))
	}
}

const header = `{"version":2,"width":80,"height":24,"env":{"TERM":"xterm"}}` + "\n"

func cast(events string) *castfile.Reader {
	return castfile.NewReader(strings.NewReader(header + events))
}

// recorder notes when each write came.
type recorder struct {
	clk   *clock.Fake
	start time.Time
	at    []time.Duration
	out   bytes.Buffer
}

func (r *recorder) Write(p []byte) (int, error) {
	r.at = append(r.at, r.clk.Now().Sub(r.start))
	return r.out.Write(p)
}

func TestTerminalTiming(t *testing.T) {
	t.Parallel()
	const events = `[1, "o", "a"]
[1.5, "i", "typed"]
[2, "m", "marker"]
[11, "o", "b"]
[5, "o", "c"]
[12, "o", "d"]
`
	for name, c := range map[string]struct {
		o    Options
		want []time.Duration
	}{
		"as recorded":  {Options{Speed: 1}, []time.Duration{1 * time.Second, 11 * time.Second, 11 * time.Second, 12 * time.Second}},
		"faster":       {Options{Speed: 2}, []time.Duration{500 * time.Millisecond, 5500 * time.Millisecond, 5500 * time.Millisecond, 6 * time.Second}},
		"short pauses": {Options{Speed: 2, MaxPause: 2 * time.Second}, []time.Duration{500 * time.Millisecond, 1500 * time.Millisecond, 1500 * time.Millisecond, 2 * time.Second}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clk := clock.NewFake(time.Unix(0, 0))
			w := &recorder{clk: clk, start: clk.Now()}
			c.o.Clock = clk
			done := make(chan error, 1)
			go func() { done <- Terminal(t.Context(), cast(events), w, c.o) }()
			at := time.Duration(0)
			for _, next := range slices.Compact(slices.Clone(c.want)) {
				if err := clk.BlockUntil(t.Context(), 1); err != nil {
					t.Fatal(err)
				}
				clk.Advance(next - at)
				at = next
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if w.out.String() != "abcd"+undo+"\r\n\x1b[J" {
				t.Errorf("wrote %q", w.out.String())
			}
			for i, want := range c.want {
				if w.at[i] != want {
					t.Errorf("write %d came at %v, want %v", i, w.at[i], want)
				}
			}
		})
	}
}

// TestTerminalStops: a recording stopped during a pause, however long,
// leaves the terminal as it was.
func TestTerminalStops(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	w := writerFunc(func(p []byte) (int, error) {
		cancel()
		return len(p), nil
	})
	var out bytes.Buffer
	err := Terminal(ctx, cast(`[0, "o", "\u001b[?1049h\u001b[?25l"]
[1e300, "o", "never"]`), io.MultiWriter(&out, w), Options{Speed: 0.01, Clock: clock.New()})
	if !errors.Is(err, context.Canceled) || out.String() != "\x1b[?1049h\x1b[?25l\x1b[?1049l"+undo+"\r\n\x1b[J" {
		t.Errorf("stopped = %v, %q", err, out.String())
	}
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// TestTerminalStopsInAnEvent: a stop ends a large event too, between two
// sequences.
func TestTerminalStopsInAnEvent(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	var out bytes.Buffer
	n := 0
	w := writerFunc(func(p []byte) (int, error) {
		if n++; n == 3 {
			cancel()
		}
		return out.Write(p)
	})
	const one = "\x1b[31m日\x1b[999b"
	err := Terminal(ctx, cast(`[0, "o", "`+strings.ReplaceAll(strings.Repeat(one, 10000), "\x1b", `\u001b`)+`"]`), w,
		Options{Speed: 1, Clock: clock.New(), Width: 100})
	played, ok := strings.CutSuffix(out.String(), undo+"\r\n\x1b[J")
	if !errors.Is(err, context.Canceled) || !ok || n != 4 {
		t.Fatalf("stopped = %v after %d writes, ending %q", err, n, out.String()[max(0, out.Len()-80):])
	}
	want := strings.Repeat("\x1b[31m日\x1b[100b", 10000)
	if len(played) < 2*maxPiece || len(played) > 4*maxPiece || !strings.HasPrefix(want, played) || !harmless.MatchString(played) {
		t.Errorf("wrote %d bytes: %q", len(played), played)
	}
}

// TestTerminalASCII: a terminal that doesn't read UTF-8 gets no byte it
// could take for a control character.
func TestTerminalASCII(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	// U+071B ends in 0x9b, which is CSI there.
	if err := Terminal(t.Context(), cast(`[0, "o", "a\u071b6n e\u0301\u200d\u00e9\ue0b0\ud83d\udc69\r\n"]`), &out,
		Options{Speed: 1, Clock: clock.New(), ASCII: true}); err != nil {
		t.Fatal(err)
	}
	if want := "a?6n e???\r\n" + undo + "\x1b[J"; out.String() != want {
		t.Errorf("wrote %q, want %q", out.String(), want)
	}
}

func TestSize(t *testing.T) {
	t.Parallel()
	w, h, err := Size(t.Context(), cast(`[0, "r", "200x10"]
[1, "o", "999x999"]
[2, "r", "100x50"]
[3, "r", "nonsense"]
[4, "r", "300x"]`))
	if w != 200 || h != 50 || err != nil {
		t.Errorf("Size = %d, %d, %v", w, h, err)
	}
	if w, h, err := Size(t.Context(), castfile.NewReader(strings.NewReader(""))); w != 0 || h != 0 || err != nil {
		t.Errorf("Size of nothing = %d, %d, %v", w, h, err)
	}
	broken := errors.New("broken")
	if _, _, err := Size(t.Context(), castfile.NewReader(iotest.ErrReader(broken))); !errors.Is(err, broken) {
		t.Errorf("Size of a broken file = %v", err)
	}
}

// TestQuiet: typed keys aren't shown while the terminal is quiet, signal
// keys are kept, and what was typed is gone afterwards.
func TestQuiet(t *testing.T) {
	t.Parallel()
	Quiet(-1)()
	ptm, pts, err := directsession.OpenPTY()
	if err != nil {
		t.Skip("no pty:", err)
	}
	defer func() { _ = ptm.Close(); _ = pts.Close() }()
	fd := int(pts.Fd())
	before, err := unix.IoctlGetTermios(fd, getSettings)
	if err != nil {
		t.Fatal(err)
	}
	// Without discard, which would take the typed text before it can be
	// waited for.
	restore := silence(fd)
	during, err := unix.IoctlGetTermios(fd, getSettings)
	if err != nil {
		t.Fatal(err)
	}
	if during.Lflag&(unix.ECHO|unix.ICANON) != 0 || during.Lflag&unix.ISIG == 0 || during.Oflag != before.Oflag {
		t.Errorf("quiet = %+v, was %+v", during, before)
	}
	if _, err := ptm.WriteString("typed\n"); err != nil {
		t.Fatal(err)
	}
	// On Linux what is typed reaches the terminal a moment after the write.
	if n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 60_000); n != 1 || err != nil { //nolint:gosec // G115: file descriptors are small
		t.Fatalf("what was typed didn't arrive: %d, %v", n, err)
	}
	restore()
	after, err := unix.IoctlGetTermios(fd, getSettings)
	if err != nil {
		t.Fatal(err)
	}
	if after.Lflag != before.Lflag {
		t.Errorf("restored %x, want %x", after.Lflag, before.Lflag)
	}
	// Only what is typed from now on is read.
	if _, err := ptm.WriteString("next\n"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if n, err := pts.Read(buf); err != nil || string(buf[:n]) != "next\n" {
		t.Errorf("read %q, %v", buf[:n], err)
	}
}

// TestQuietPaste: a paste larger than a terminal holds is dropped too. Were
// it kept, the terminal would take no more of it, and no signal keys.
func TestQuietPaste(t *testing.T) {
	t.Parallel()
	ptm, pts, err := directsession.OpenPTY()
	if err != nil {
		t.Skip("no pty:", err)
	}
	defer func() { _ = ptm.Close(); _ = pts.Close() }()
	restore := Quiet(int(pts.Fd()))
	defer restore()
	wrote := make(chan error, 1)
	go func() {
		_, err := ptm.WriteString(strings.Repeat("typed\n", 50_000))
		wrote <- err
	}()
	select {
	case err := <-wrote:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Minute):
		t.Fatal("the terminal takes no more")
	}
}

func TestPlayErrors(t *testing.T) {
	t.Parallel()
	broken := errors.New("broken")
	bad := writerFunc(func([]byte) (int, error) { return 0, broken })
	o := Options{Speed: 1, Clock: clock.New()}
	if err := Terminal(t.Context(), cast(`[0, "o", "a"]`), bad, o); !errors.Is(err, broken) {
		t.Errorf("Terminal = %v", err)
	}
	if err := Terminal(t.Context(), cast(""), bad, o); !errors.Is(err, broken) {
		t.Errorf("Terminal of nothing = %v", err)
	}
	if err := Terminal(t.Context(), castfile.NewReader(iotest.ErrReader(broken)), io.Discard, o); !errors.Is(err, broken) {
		t.Errorf("Terminal of a broken file = %v", err)
	}
	if err := Plain(t.Context(), cast("[0, \"o\", \"a\\n\"]"), bad); !errors.Is(err, broken) {
		t.Errorf("Plain = %v", err)
	}
	r := castfile.NewReader(io.MultiReader(strings.NewReader(header), iotest.ErrReader(broken)))
	if err := Plain(t.Context(), r, io.Discard); !errors.Is(err, broken) {
		t.Errorf("Plain of a broken file = %v", err)
	}
	var out bytes.Buffer
	if err := Plain(t.Context(), cast(`[0, "o", "a\u001b]0;t\u0007"]
[99999, "o", "b"]`), &out); err != nil || out.String() != "ab\n" {
		t.Errorf("Plain = %q, %v", out.String(), err)
	}
}
