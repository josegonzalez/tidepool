package gateway

import (
	"slices"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// globalLog records how held global requests were answered.
type globalLog struct {
	mu  sync.Mutex
	got []string
	n   chan struct{}
}

func (l *globalLog) add(s string) {
	l.mu.Lock()
	l.got = append(l.got, s)
	l.mu.Unlock()
	l.n <- struct{}{}
}

// Global requests held while the hop opens are answered in the order
// they came, as the client matches answers to them: refused ones in
// their turn behind the forwards before them.
func TestGlobalsAnswerInOrder(t *testing.T) {
	t.Parallel()
	log := &globalLog{n: make(chan struct{}, 2*maxHeldGlobal)}
	g := &globals{start: make(chan func(*ssh.Request), 1), refuse: func(req *ssh.Request) {
		if req.WantReply {
			log.add("refused " + req.Type)
		}
	}}
	reqs := make(chan *ssh.Request)
	go g.run(reqs)
	defer close(reqs)
	req := func(typ string, wantReply bool) *ssh.Request {
		return &ssh.Request{Type: typ, WantReply: wantReply, Payload: []byte("p")}
	}
	// Nothing held: refused at once.
	reqs <- req("keepalive@openssh.com", true)
	<-log.n
	// A forward is held, and the requests after it behind it; past
	// maxQueuedGlobal forwards are refused in their turn too.
	reqs <- req(reqTCPIPForward, true)
	reqs <- req("keepalive@openssh.com", true)
	reqs <- req("no-reply@example.com", false)
	for range maxQueuedGlobal {
		reqs <- req(reqStreamForward, true)
	}
	for range maxHeldGlobal - maxQueuedGlobal - 2 {
		reqs <- req(reqTCPIPCancel, true)
	}
	// Past maxHeldGlobal nothing more is read until the hop opens: this
	// one is handed on rather than refused.
	late := make(chan struct{})
	go func() {
		reqs <- req("late@example.com", true)
		close(late)
	}()
	g.serve(func(req *ssh.Request) { log.add("handled " + req.Type) })
	g.serve(func(*ssh.Request) { t.Error("a second handler was used") })
	for range maxHeldGlobal + 1 {
		<-log.n
	}
	<-late
	log.mu.Lock()
	defer log.mu.Unlock()
	want := []string{"refused keepalive@openssh.com", "handled " + reqTCPIPForward, "refused keepalive@openssh.com"}
	for range maxQueuedGlobal - 1 {
		want = append(want, "handled "+reqStreamForward)
	}
	want = append(want, "refused "+reqStreamForward)
	for range maxHeldGlobal - maxQueuedGlobal - 2 {
		want = append(want, "refused "+reqTCPIPCancel)
	}
	want = append(want, "handled late@example.com")
	if !slices.Equal(log.got, want) {
		t.Errorf("answered\n%q\nwant\n%q", log.got, want)
	}
}
