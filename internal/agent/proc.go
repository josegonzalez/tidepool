package agent

import (
	"context"
	"sync"
	"time"
)

// maxProcRead is the most the agent reads of a process's file in /proc.
// What it looks for is at the start of each.
const maxProcRead = 4 << 10

// readProc reads the start of the file name, such as cmdline or status,
// of the process pid. A process's owner chooses how long some of them
// are: a command line can be made any range of the process's memory, with
// prctl(PR_SET_MM_MAP), and status lists every group. So each is read
// through this, never whole.
func readProc(sys System, pid, name string) ([]byte, error) {
	return sys.ReadFileMax(procDir+"/"+pid+"/"+name, maxProcRead)
}

const (
	// cmdlineWait is how long the command lines of a heartbeat are waited
	// for, all together.
	cmdlineWait = time.Second
	// maxStuckReads is the most reads that are left waiting: each keeps a
	// thread of the agent's.
	maxStuckReads = 4
)

// cmdlines reads the command lines of processes of any user's. The kernel
// takes one from the process's memory, and a user can have a read of that
// wait without end: with userfaultfd(2), which Linux before 5.11 lets
// everyone use on memory the kernel reads. Such a read is left behind,
// and its process isn't read again until it ends.
type cmdlines struct {
	mu    sync.Mutex
	stuck map[string]bool
}

// read is the start of the command line of the process pid, nil when the
// process is gone. ok is false when it couldn't be read before ctx ended,
// or because of a read that is stuck.
func (c *cmdlines) read(ctx context.Context, sys System, pid string) (_ []byte, ok bool) {
	c.mu.Lock()
	skip := c.stuck[pid] || len(c.stuck) >= maxStuckReads
	c.mu.Unlock()
	if skip || ctx.Err() != nil {
		return nil, false
	}
	// The read's own, which this only looks at once done is closed.
	var line []byte
	done := make(chan struct{})
	go func() {
		line, _ = readProc(sys, pid, "cmdline")
		c.mu.Lock()
		defer c.mu.Unlock()
		close(done)
		delete(c.stuck, pid)
	}()
	select {
	case <-done:
		return line, true
	case <-ctx.Done():
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-done:
		return line, true
	default:
	}
	if c.stuck == nil {
		c.stuck = map[string]bool{}
	}
	c.stuck[pid] = true
	return nil, false
}
