package gateway

import (
	"iter"

	"golang.org/x/crypto/ssh"
)

// maxWaiting is how many bytes of a channel's requests may wait before no more
// are read, each counted with requestCost besides its type and payload.
const (
	maxWaiting  = 512 << 10
	requestCost = 128
)

// requests are a session channel's requests. They are read while one of them
// waits for its answer, so that the channel's close is seen meanwhile.
type requests struct {
	// next has the requests in the order in which they came. A nil one
	// follows those that came before over was closed.
	next chan *ssh.Request
	// over is closed by who reads next, once the channel's input ended.
	over chan struct{}
	// gone is closed once the channel closed.
	gone chan struct{}
}

// readRequests reads in until it is closed. Who calls it reads next until that
// is closed.
func readRequests(in <-chan *ssh.Request) *requests {
	r := &requests{next: make(chan *ssh.Request), over: make(chan struct{}), gone: make(chan struct{})}
	go r.read(in)
	return r
}

func (r *requests) read(in <-chan *ssh.Request) {
	defer close(r.next)
	over, open := r.over, true
	var waiting []*ssh.Request
	held := 0
	// before is how many of those in in came before over was closed, and -1
	// once the nil one followed them.
	before := -1
	add := func(req *ssh.Request) {
		waiting = append(waiting, req)
		held += cost(req)
	}
	for open || len(waiting) > 0 {
		if before == 0 {
			before = -1
			add(nil)
		}
		from := in
		if !open || held >= maxWaiting {
			from = nil
		}
		var next chan<- *ssh.Request
		var first *ssh.Request
		if len(waiting) > 0 {
			next, first = r.next, waiting[0]
		}
		select {
		case req, ok := <-from:
			if !ok {
				open = false
				close(r.gone)
				continue
			}
			add(req)
			if before > 0 {
				before--
			}
		case next <- first:
			held -= cost(first)
			waiting[0], waiting = nil, waiting[1:]
		case <-over:
			over, before = nil, len(in)
		}
	}
}

// cost is what a request counts for maxWaiting.
func cost(req *ssh.Request) int {
	if req == nil {
		return 0
	}
	return requestCost + len(req.Type) + len(req.Payload)
}

// requestsOf is the requests of reqs until it is closed. It calls sent when
// it ends, and at a nil one.
func requestsOf(reqs <-chan *ssh.Request, sent func()) iter.Seq[*ssh.Request] {
	return func(yield func(*ssh.Request) bool) {
		defer sent()
		for req := range reqs {
			if req == nil {
				sent()
			} else if !yield(req) {
				return
			}
		}
	}
}
