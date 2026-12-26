package commands

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/mitchellh/cli"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// playedCast is a recording of a terminal that sets a title and hides the
// cursor, with a pause of an hour.
const playedCast = `{"version":2,"width":120,"height":40,"env":{"TERM":"xterm"}}
[0, "o", "\u001b]0;owned\u0007\u001b[?25l\u001b[31mone\r\n"]
[3600, "o", "two"]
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
	if out := ok(t, "recordings", "play", "r1"); out != "one\ntwo\n" {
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
	run := func(width int, args []string, during func(*clock.Fake)) (int, string, string) {
		t.Helper()
		ui, out, clk := cli.NewMockUi(), &bytes.Buffer{}, clock.NewFake(time.Unix(0, 0))
		meta := command.NewMeta(t.Context(), "tidepool", "dev")
		meta.Ui = ui
		c := &RecordingsPlayCommand{apiCommand: apiCommand{Meta: *meta}, clock: clk, stdout: out,
			size: func() (int, int, bool) { return width, 50, true }}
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
	if code != 0 || out != "\x1b[?25l\x1b[31mone\r\ntwo"+undo+"\r\n" {
		t.Errorf("play = %d, %q", code, out)
	}
	if !strings.Contains(said, "was 120x40 and yours is 80x50") || !strings.Contains(said, "End of recording r1") {
		t.Errorf("said %q", said)
	}
	code, out, said = run(200, nil, func(*clock.Fake) {
		if err := syscall.Kill(os.Getpid(), syscall.SIGTSTP); err != nil {
			t.Error(err)
		}
	})
	if code != command.ExitCodeInterrupt || out != "\x1b[?25l\x1b[31mone\r\n"+undo {
		t.Errorf("stopped = %d, %q", code, out)
	}
	if strings.Contains(said, "yours is") || strings.Contains(said, "End of") {
		t.Errorf("said %q", said)
	}
}
