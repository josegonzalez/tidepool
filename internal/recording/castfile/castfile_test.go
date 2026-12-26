package castfile

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestReader(t *testing.T) {
	t.Parallel()
	cast := `{"version":2,"width":80,"height":24,"env":{"TERM":"xterm"}}` + "\n" +
		`[0.5, "o", "a"]` + "\r\n\nnot json\n[1]\n[\"x\",\"o\",\"b\"]\n" +
		`[1, "o", "` + strings.Repeat("x", maxEventLine) + `"]` + "\n" + `[2, "i", "c"]`
	r := NewReader(strings.NewReader(cast))
	if h, err := r.Header(); err != nil || h.Width != 80 || h.Height != 24 || h.Env["TERM"] != "xterm" {
		t.Fatalf("header = %+v, %v", h, err)
	}
	for _, want := range []Event{{0.5, "o", "a"}, {2, "i", "c"}} {
		if ev, err := r.Next(); err != nil || ev != want {
			t.Errorf("event = %+v, %v; want %+v", ev, err, want)
		}
	}
	if _, err := r.Next(); !errors.Is(err, io.EOF) {
		t.Errorf("after the last = %v", err)
	}
}

func TestReaderOfOthers(t *testing.T) {
	t.Parallel()
	if _, err := NewReader(strings.NewReader("")).Next(); !errors.Is(err, io.EOF) {
		t.Errorf("an empty file = %v", err)
	}
	r := NewReader(strings.NewReader("[1]\n" + `[1, "o", "a"]`))
	if ev, err := r.Next(); err != nil || ev.Data != "a" {
		t.Errorf("after a header that isn't one = %+v, %v", ev, err)
	}
	if h, err := NewReader(strings.NewReader(`{"width":5}`)).Header(); err != nil || h.Width != 5 {
		t.Errorf("a header alone = %+v, %v", h, err)
	}
	broken := errors.New("broken")
	r = NewReader(io.MultiReader(strings.NewReader("{}\n"), iotest.ErrReader(broken)))
	if _, err := r.Next(); !errors.Is(err, broken) {
		t.Errorf("a file that can't be read = %v", err)
	}
}
