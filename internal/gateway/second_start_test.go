package gateway

import (
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestSecondStart: a session channel starts one thing. Another start on
// it never reaches the server, whether the first ran, was refused or
// wanted no answer, so what runs is what the session is recorded as.
func TestSecondStart(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		refuse, reply bool
	}{
		"after a refused one":                {refuse: true, reply: true},
		"after a refused one with no answer": {refuse: true},
		"after one that runs":                {reply: true},
		"after one with no answer":           {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, client, _ := commandEnv(t, func(_ *env, ch ssh.Channel) uint32 {
				_, _ = io.WriteString(ch, "ran\n")
				return 0
			})
			e.sshd.mu.Lock()
			e.sshd.rejectShell = c.refuse
			e.sshd.mu.Unlock()
			ch, reqs, err := client.OpenChannel("session", nil)
			if err != nil {
				t.Fatal(err)
			}
			go ssh.DiscardRequests(reqs)
			if ok, err := ch.SendRequest("shell", c.reply, nil); err != nil || ok != (c.reply && !c.refuse) {
				t.Fatalf("shell = %v, %v", ok, err)
			}
			for _, typ := range []string{"exec", "subsystem", "shell"} {
				var payload []byte
				if typ != "shell" {
					payload = ssh.Marshal(struct{ Name string }{"run"})
				}
				if ok, err := ch.SendRequest(typ, true, payload); err != nil || ok {
					t.Errorf("%s = %v, %v, want it refused", typ, ok, err)
				}
			}
			// The first goes on.
			if !c.refuse {
				if _, err := io.WriteString(ch, "input"); err != nil {
					t.Fatal(err)
				}
				_ = ch.CloseWrite()
				if out, err := io.ReadAll(ch); err != nil || string(out) != "input" {
					t.Errorf("the shell printed %q, %v", out, err)
				}
			}
			// Nothing else says when the server has seen a shell that wanted
			// no answer.
			var starts []string
			eventually(t, "the shell", func() bool {
				_, requests, _ := e.sshd.recorded()
				starts = slices.DeleteFunc(requests, func(r string) bool { return !startRequests[r] })
				return len(starts) > 0
			})
			_ = ch.Close()
			if !slices.Equal(starts, []string{"shell"}) {
				t.Errorf("the server was asked to start %q, want the shell alone", starts)
			}
		})
	}
}

// TestInputBeforeTheClose: a client may send its command, the input and
// the channel's close without waiting for an answer, and the command
// reads all of the input.
func TestInputBeforeTheClose(t *testing.T) {
	t.Parallel()
	read := make(chan string, 1)
	_, client, _ := commandEnv(t, func(_ *env, ch ssh.Channel) uint32 {
		b, _ := io.ReadAll(ch)
		read <- string(b)
		return 0
	})
	for name, want := range map[string]string{"short": "some input", "long": strings.Repeat("some input\n", 50_000), "none": ""} {
		for range 20 {
			ch, reqs, err := client.OpenChannel("session", nil)
			if err != nil {
				t.Fatal(err)
			}
			go ssh.DiscardRequests(reqs)
			if _, err := ch.SendRequest("exec", false, ssh.Marshal(struct{ Command string }{"read"})); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(ch, want); err != nil {
				t.Fatal(err)
			}
			if err := ch.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-read:
				if got != want {
					t.Fatalf("%s: the command read %d bytes, want %d", name, len(got), len(want))
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("%s: the command didn't end", name)
			}
		}
	}
}

// TestInputNobodyReads: a command that doesn't read its input holds up
// the close of the user's channel for inputWait at most.
func TestInputNobodyReads(t *testing.T) {
	t.Parallel()
	closed := make(chan struct{})
	e, client, _ := commandEnv(t, func(_ *env, ch ssh.Channel) uint32 {
		for {
			if _, err := ch.SendRequest("window", true, nil); err != nil {
				close(closed)
				return 0
			}
			time.Sleep(time.Millisecond)
		}
	})
	ch, reqs, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	if ok, err := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{"wait"})); err != nil || !ok {
		t.Fatalf("exec = %v, %v", ok, err)
	}
	// More than the server's side of the channel takes unread.
	if _, err := ch.Write(make([]byte, 3<<20)); err != nil {
		t.Fatal(err)
	}
	before := e.clock.Waiters()
	_ = ch.Close()
	eventually(t, "the gateway waiting for the input", func() bool { return e.clock.Waiters() > before })
	select {
	case <-closed:
		t.Error("the command's channel closed before the input had its time")
	default:
	}
	eventually(t, "the close", func() bool {
		e.clock.Advance(inputWait)
		select {
		case <-closed:
			return true
		default:
			return false
		}
	})
}
