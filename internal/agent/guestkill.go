package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"runtime"
	"slices"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// GuestKillCommand is the hidden command the agent runs, as root, to
// kill every process of an ended guest account (§7.17.1).
const GuestKillCommand = "guest-kill"

// accountKiller is what killing an account's processes takes of the
// system, for tests.
type accountKiller struct {
	// guests reads the files in GuestsDir, and returns what reports
	// whether a uid is a guest account's, or a subordinate uid taken from
	// one, by them.
	guests    func() (func(uid int) bool, error)
	setgroups func(gids []int) error
	// setresuid, getuid and geteuid are the calling thread's.
	setresgid, setresuid func(r, e, s int) error
	getuid, geteuid      func() int
	kill                 func(pid int, sig syscall.Signal) error
	// scheduling reads how the calling thread is scheduled, and returns
	// what has it scheduled that way again, called from any thread.
	scheduling func() (reset func())
}

// KillAccount kills every process of each of the uids, an account's own
// and its subordinate ones, one uid after the other: all of a uid's
// processes at once, first stopping them and then killing them. Nothing
// reads /proc for pids, so a process that starts meanwhile isn't missed,
// and a pid that is used again isn't hit by mistake.
//
// The calling process, which must be root, takes each uid in turn as its
// effective uid, with as, a uid nothing else has, as its real uid, root's
// as its saved uid, and gid and no other group, and sends each signal
// with kill(-1, sig), which reaches every process the caller may signal
// but itself and init. Linux lets a process signal another when the
// sender's real or effective uid equals the target's real or saved uid
// (kill(2)). So:
//
//   - the caller reaches every process whose real or saved uid is uid,
//     by its effective uid, which is every process of the account under
//     it, one running a set-uid program included, since that keeps its
//     real uid;
//   - the caller reaches no one else: no process has as for its real or
//     saved uid, the sender's own saved uid doesn't count, and Linux
//     takes root's capabilities from the effective set as the effective
//     uid stops being root's;
//   - the account's processes can't signal the caller, to stop or kill
//     it before it is done, whichever uid it has just then: their real
//     and effective uids are the account's, and the caller's real and
//     saved uids are as and root's. They can't trace it either, which
//     takes all three of its uids.
//
// Only the thread that signals takes the uids, and it runs nothing else.
// The process's others stay root's, which the account's processes can
// signal and trace no more than that one: Linux checks the uids of the
// thread, and for a signal to the process those of its first thread.
//
// Root's saved uid is what lets the caller take the next uid: it goes
// back to root's effective uid in between, and signals nothing until it
// has seen that it has the next. While it has a uid, that uid's processes
// may lower its scheduling priority or choose its CPUs, which goes by the
// target's effective uid. The thread undoes that once it is back at
// root's, when they can't any more, so it lasts for one uid. For that it
// needs a CPU, so another of the process's threads, whose scheduling they
// can't change, undoes it every schedulingReset too. In a container
// without CAP_SYS_NICE only the thread itself may, and only its CPUs. The
// agent ends a run that takes too long, and orders the uids anew each
// time (steps.endProcesses). A run that is ended halfway has killed the
// uids before, and left the others as they were, but that the processes
// of the one it was at may be stopped.
//
// It skips a uid that isn't a guest account's by the files in GuestsDir,
// which it reads before it does anything, kills the others' processes,
// and then fails. It refuses the whole run for root's ids, and for an as
// that is one of the uids or that those files name. When it can't take a
// uid it stops there. The process is of no use afterwards: only the
// guest-kill command calls it.
func KillAccount(uids []int, gid, as int) error { return hostKiller.run(uids, gid, as) }

func (k accountKiller) run(uids []int, gid, as int) error {
	if len(uids) == 0 || slices.Min(uids) <= 0 || gid <= 0 || as <= 0 || slices.Contains(uids, as) {
		return fmt.Errorf("the uids %d, gid %d and spare uid %d aren't ones to kill an account's processes with", uids, gid, as)
	}
	guest, err := k.guests()
	if err != nil {
		return fmt.Errorf("reading the guest accounts: %w", err)
	}
	if guest(as) {
		return fmt.Errorf("the spare uid %d is a guest account's", as)
	}
	var errs []error
	var ours []int
	for _, uid := range uids {
		if !guest(uid) {
			errs = append(errs, fmt.Errorf("the uid %d isn't a guest account's", uid))
			continue
		}
		ours = append(ours, uid)
	}
	if len(ours) == 0 {
		return errors.Join(errs...)
	}
	if err := k.setgroups([]int{}); err != nil {
		return fmt.Errorf("dropping the groups: %w", err)
	}
	if err := k.setresgid(gid, gid, gid); err != nil {
		return fmt.Errorf("taking the gid %d: %w", gid, err)
	}
	// It is never unlocked: nothing else may run with the uids it takes.
	runtime.LockOSThread()
	done := make(chan struct{})
	defer close(done)
	reset := k.scheduling()
	go resetScheduling(reset, done)
	for _, uid := range ours {
		if err := k.take(uid, as, reset); err != nil {
			return errors.Join(append(errs, err)...)
		}
		for _, sig := range []syscall.Signal{syscall.SIGSTOP, syscall.SIGKILL} {
			if err := k.kill(-1, sig); err != nil && !errors.Is(err, syscall.ESRCH) {
				errs = append(errs, fmt.Errorf("signalling uid %d's processes: %w", uid, err))
				break
			}
		}
	}
	return errors.Join(errs...)
}

// schedulingReset is how often the helper's signalling thread is given its
// scheduling back.
const schedulingReset = 10 * time.Millisecond

// resetScheduling calls reset every schedulingReset until done is closed.
func resetScheduling(reset func(), done <-chan struct{}) {
	c := clock.New()
	for {
		select {
		case <-c.After(schedulingReset):
			reset()
		case <-done:
			return
		}
	}
}

// take gives the calling thread uid as its effective uid, from root's, which
// only root may, and as as its real one, and calls reset in between.
// Signalling every process as
// anyone else would reach theirs too, so it fails unless both are seen
// to be so.
func (k accountKiller) take(uid, as int, reset func()) error {
	if err := k.setresuid(as, 0, 0); err != nil {
		return fmt.Errorf("taking root's uid back: %w", err)
	}
	reset()
	if err := k.setresuid(as, uid, 0); err != nil {
		return fmt.Errorf("taking the uid %d: %w", uid, err)
	}
	if k.getuid() != as || k.geteuid() != uid {
		return fmt.Errorf("the thread didn't become uid %d", uid)
	}
	return nil
}

// hostGuests is guestUIDs on the system's GuestsDir.
func hostGuests() (func(uid int) bool, error) { return guestUIDs(HostSystem{}, GuestsDir) }

// guestUIDs reads the files in dir, GuestsDir but in tests, and returns what
// reports whether one of them says a uid is a guest account's or a
// subordinate uid taken from one.
func guestUIDs(sys System, dir string) (func(uid int) bool, error) {
	var marks []guestMark
	des, err := sys.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, de := range des {
		b, err := sys.ReadFile(dir + "/" + de.Name())
		if err != nil {
			continue
		}
		if m, ok := parseMark(b); ok {
			marks = append(marks, m)
		}
	}
	return func(uid int) bool {
		return slices.ContainsFunc(marks, func(m guestMark) bool { return m.holds(uid) })
	}, nil
}
