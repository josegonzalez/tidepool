package homesync

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// TestHashingReaderStop reads a hashingReader to its end and stops it:
// stop reports what was read, and a read after it fails.
func TestHashingReaderStop(t *testing.T) {
	t.Parallel()
	r := &hashingReader{r: strings.NewReader("alpha"), h: sha256.New()}
	buf := make([]byte, 3)
	if n, err := r.Read(buf); n != 3 || err != nil {
		t.Fatalf("Read = %d, %v", n, err)
	}
	if r.stopped || r.ended {
		t.Fatal("stopped or ended before its end")
	}
	if _, err := io.ReadAll(r); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte("alpha"))
	n, sum, ended, rerr := r.stop()
	if n != 5 || sum != hex.EncodeToString(want[:]) || !ended || rerr != nil {
		t.Errorf("stop = %d, %s, %v", n, sum, ended)
	}
	if n, err := r.Read(buf); n != 0 || !errors.Is(err, errReaderStopped) {
		t.Errorf("Read after stop = %d, %v", n, err)
	}
	// A reader stopped before its end didn't end.
	short := &hashingReader{r: strings.NewReader("alpha"), h: sha256.New()}
	_, _ = short.Read(buf)
	if n, _, ended, _ := short.stop(); n != 3 || ended {
		t.Errorf("short stop = %d, %v", n, ended)
	}
}

// zeros reads as zeros without end.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// TestHashingReaderStopWhileRead stops a hashingReader another goroutine
// is still reading, as a transport does after a request that failed or
// was answered early. The race detector fails it when stop and Read
// aren't safe together.
func TestHashingReaderStopWhileRead(t *testing.T) {
	t.Parallel()
	r := &hashingReader{r: zeros{}, h: sha256.New()}
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 512)
		_, err := r.Read(buf)
		close(started)
		for err == nil {
			_, err = r.Read(buf)
		}
		done <- err
	}()
	<-started
	n, _, ended, _ := r.stop()
	if n < 512 || n%512 != 0 || ended {
		t.Errorf("stop = %d, %v", n, ended)
	}
	if err := <-done; !errors.Is(err, errReaderStopped) {
		t.Errorf("the reader ended with %v", err)
	}
	if again, _, _, _ := r.stop(); again != n {
		t.Errorf("read %d more after stop", again-n)
	}
}

// TestHashingReaderError keeps the error a read failed with, which its
// end isn't.
func TestHashingReaderError(t *testing.T) {
	t.Parallel()
	bad := errors.New("input/output error")
	r := &hashingReader{r: io.MultiReader(strings.NewReader("al"), iotest.ErrReader(bad)), h: sha256.New()}
	if _, err := io.ReadAll(r); !errors.Is(err, bad) {
		t.Fatalf("ReadAll = %v", err)
	}
	if n, _, ended, err := r.stop(); n != 2 || ended || !errors.Is(err, bad) {
		t.Errorf("stop = %d, %v, %v", n, ended, err)
	}
}
