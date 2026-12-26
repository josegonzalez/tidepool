package commands

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/mitchellh/cli"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// playedCast is a recording of a terminal that sets a title and hides the
// cursor, with a pause of an hour.
const playedCast = `{"version":2,"width":120,"height":40,"env":{"TERM":"xterm"}}
[0, "o", "\u001b]0;owned\u0007\u001b[?25l\u001b[31mone\r\n"]
[3600, "o", "two\u00e9"]
[3600, "r", "130x20"]
`

func playServer(t *testing.T) {
	t.Helper()
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/recordings/r1.cast":
			_, _ = w.Write([]byte(playedCast))
		case "/api/recordings/cut.cast":
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte("{}"))
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"no recording"}}`))
		}
	}))
	t.Cleanup(hs.Close)
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("bob"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TIDEPOOL_SERVER", hs.URL)
	t.Setenv("TIDEPOOL_TOKEN_FILE", token)
}

// TestRecordingsPlayCLI: without a terminal, the output is plain text at
// once. It sets the environment, so it isn't parallel.
func TestRecordingsPlayCLI(t *testing.T) {
	playServer(t)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	if out := ok(t, "recordings", "play", "r1"); out != "one\ntwoé\n" {
		t.Errorf("play = %q", out)
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Errorf("left %v behind", left)
	}
	for _, args := range [][]string{{"nope"}, {"cut"}, {"r1", "--speed", "0"}, {"r1", "--speed", "NaN"}, {"r1", "--speed", "+Inf"}, {"r1", "--max-pause", "-1s"}} {
		fail(t, append([]string{"recordings", "play"}, args...)...)
	}
	t.Setenv("TMPDIR", filepath.Join(tmp, "gone"))
	if out := fail(t, "recordings", "play", "r1"); !strings.Contains(out, "TMPDIR") {
		t.Errorf("without a folder for it = %q", out)
	}
}

// TestRecordingsPlayTerminal: on a terminal, the recording plays with its
// timing, and a key that stops a program puts the terminal back too. It
// sets the environment and signals the process, so it isn't parallel.
func TestRecordingsPlayTerminal(t *testing.T) {
	playServer(t)
	const undo = "\x0f\x1b(B\x1b)B\x1b[0m\x1b[?7h\x1b[?25h\x1b[4l"
	quiet, locale := 0, "en_US.UTF-8"
	run := func(width int, args []string, during func(*clock.Fake)) (int, string, string) {
		t.Helper()
		ui, out, clk := cli.NewMockUi(), &bytes.Buffer{}, clock.NewFake(time.Unix(0, 0))
		meta := command.NewMeta(t.Context(), "tidepool", "dev")
		meta.Ui = ui
		c := &RecordingsPlayCommand{apiCommand: apiCommand{Meta: *meta}, clock: clk, stdout: out,
			size: func() (int, int, bool) { return width, 50, true },
			quiet: func() func() {
				quiet++
				return func() {
					if !strings.HasSuffix(out.String(), "\x1b[J") {
						t.Error("typed keys show before the terminal is back")
					}
					quiet--
				}
			},
			getenv: func(k string) string { return map[string]string{"LANG": locale}[k] }}
		done := make(chan int, 1)
		go func() { done <- c.Run(append([]string{"r1"}, args...)) }()
		if err := clk.BlockUntil(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		during(clk)
		code := <-done
		return code, out.String(), ui.OutputWriter.String() + ui.ErrorWriter.String()
	}
	code, out, said := run(80, []string{"--speed", "2", "--max-pause", "10s"}, func(clk *clock.Fake) { clk.Advance(5 * time.Second) })
	if code != 0 || out != "\x1b[?25l\x1b[31mone\r\ntwoé"+undo+"\r\n\x1b[J" {
		t.Errorf("play = %d, %q", code, out)
	}
	if !strings.Contains(said, "was up to 130x40 and yours is 80x50") || !strings.Contains(said, "Press Ctrl-C to stop") || !strings.Contains(said, "End of recording r1") {
		t.Errorf("said %q", said)
	}
	for _, sig := range []syscall.Signal{syscall.SIGTSTP, syscall.SIGINT, syscall.SIGTERM} {
		code, out, said = run(200, nil, func(*clock.Fake) {
			if err := syscall.Kill(os.Getpid(), sig); err != nil {
				t.Error(err)
			}
		})
		if code != command.ExitCodeInterrupt || out != "\x1b[?25l\x1b[31mone\r\n"+undo+"\x1b[J" {
			t.Errorf("%v stopped = %d, %q", sig, code, out)
		}
		if strings.Contains(said, "yours is") || strings.Contains(said, "End of") {
			t.Errorf("%v said %q", sig, said)
		}
	}
	locale = "C"
	if _, out, said = run(80, []string{"--quiet"}, func(clk *clock.Fake) { clk.Advance(time.Hour) }); !strings.Contains(out, "two?") || said != "" {
		t.Errorf("quietly, without UTF-8 = %q, said %q", out, said)
	}
	if quiet != 0 {
		t.Errorf("%d terminals weren't put back", quiet)
	}
}

func TestUTF8Locale(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		all, ctype, lang string
		want             bool
	}{
		{"", "", "", false},
		{"", "", "en_US.UTF-8", true},
		{"", "UTF-8", "C", true},
		{"", "", "de_DE.utf8", true},
		{"C", "UTF-8", "en_US.UTF-8", false},
		{"", "de_DE.ISO8859-1", "en_US.UTF-8", false},
	} {
		env := map[string]string{"LC_ALL": c.all, "LC_CTYPE": c.ctype, "LANG": c.lang}
		if got := utf8Locale(func(k string) string { return env[k] }); got != c.want {
			t.Errorf("%+v = %v", c, got)
		}
	}
}

// TestRecordingSave: a full disk isn't reported as a problem of the server.
func TestRecordingSave(t *testing.T) {
	t.Parallel()
	ro, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ro.Close() }()
	if _, err := save(ro, strings.NewReader("cast"), unkept); err == nil || !strings.Contains(err.Error(), "can't keep") {
		t.Errorf("a file that can't be written = %v", err)
	}
	if _, err := save(io.Discard, iotest.ErrReader(errors.New("cut")), unkept); err == nil || !strings.Contains(err.Error(), "server's response") {
		t.Errorf("a response that ends early = %v", err)
	}
	if n, err := save(io.Discard, strings.NewReader("cast"), unkept); n != 4 || err != nil {
		t.Errorf("save = %d, %v", n, err)
	}
}

// TestRecordingsDownloadTerminal: a recording isn't written to a terminal,
// by either way of naming one. It sets the environment, so it isn't
// parallel.
func TestRecordingsDownloadTerminal(t *testing.T) {
	playServer(t)
	for _, output := range []string{"-", filepath.Join(t.TempDir(), "tty")} {
		ui := cli.NewMockUi()
		meta := command.NewMeta(t.Context(), "tidepool", "dev")
		meta.Ui = ui
		c := &RecordingsDownloadCommand{apiCommand: apiCommand{Meta: *meta}, terminal: func(*os.File) bool { return true }}
		code := c.Run([]string{"r1", "-o", output})
		if said := ui.OutputWriter.String() + ui.ErrorWriter.String(); code == 0 || !strings.Contains(said, "tidepool recordings play r1") {
			t.Errorf("-o %s = %d, %q", output, code, said)
		}
		if output != "-" {
			if b, err := os.ReadFile(output); err != nil || len(b) != 0 {
				t.Errorf("wrote %q, %v", b, err)
			}
		}
	}
}
