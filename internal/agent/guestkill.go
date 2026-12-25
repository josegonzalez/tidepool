package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// GuestKillCommand is the hidden command the agent runs, as root, to
// kill every process of an ended guest account at once (§7.17.1).
const GuestKillCommand = "guest-kill"

// accountKiller is what killing an account's processes takes of the
// system, for tests.
type accountKiller struct {
	// guest reports whether uid is a guest account's, or a subordinate
	// uid taken from one, by the files in GuestsDir.
	guest                func(uid int) (bool, error)
	setgroups            func(gids []int) error
	setresgid, setresuid func(r, e, s int) error
	getuid, geteuid      func() int
	kill                 func(pid int, sig syscall.Signal) error
}

// KillAccount kills every process of the uid at once, first stopping
// them and then killing them. Nothing reads /proc for pids, so a
// process that starts meanwhile isn't missed, and a pid that is used
// again isn't hit by mistake.
//
// The calling process, which must be root, takes uid as its effective
// uid and as, a uid nothing else has, as its real and saved uid, with
// gid and no other group, and sends each signal with kill(-1, sig),
// which reaches every process the caller may signal but itself and
// init. Linux lets a process signal another when the sender's real or
// effective uid equals the target's real or saved uid (kill(2)). So:
//
//   - the caller reaches every process whose real or saved uid is uid,
//     by its effective uid, which is every process of the account, one
//     running a set-uid program included, since that keeps its real
//     uid;
//   - the caller reaches no one else: no process has as for its real or
//     saved uid;
//   - the account's processes can't signal the caller, to stop or kill
//     it before it is done: their real and effective uids are uid, and
//     the caller's real and saved uids are as. They can't trace it
//     either, which takes all three of its uids.
//
// It refuses a uid that isn't a guest account's by the files in
// GuestsDir, root's ids, and an as that is uid. The process is of no use
// afterwards: only the guest-kill command calls it.
func KillAccount(uid, gid, as int) error { return hostKiller.run(uid, gid, as) }

func (k accountKiller) run(uid, gid, as int) error {
	if uid <= 0 || gid <= 0 || as <= 0 || as == uid {
		return fmt.Errorf("the uid %d, gid %d and spare uid %d aren't ones to kill an account's processes with", uid, gid, as)
	}
	ok, err := k.guest(uid)
	if err != nil {
		return fmt.Errorf("reading the guest accounts: %w", err)
	}
	if !ok {
		return fmt.Errorf("the uid %d isn't a guest account's", uid)
	}
	if err := k.setgroups([]int{}); err != nil {
		return fmt.Errorf("dropping the groups: %w", err)
	}
	if err := k.setresgid(gid, gid, gid); err != nil {
		return fmt.Errorf("taking the gid %d: %w", gid, err)
	}
	if err := k.setresuid(as, uid, as); err != nil {
		return fmt.Errorf("taking the uid %d: %w", uid, err)
	}
	// Signalling every process as anyone else would reach theirs too.
	if k.getuid() != as || k.geteuid() != uid {
		return fmt.Errorf("the process didn't become uid %d", uid)
	}
	for _, sig := range []syscall.Signal{syscall.SIGSTOP, syscall.SIGKILL} {
		if err := k.kill(-1, sig); err != nil && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("signalling uid %d's processes: %w", uid, err)
		}
	}
	return nil
}

// hostGuest is guestUID on the system's GuestsDir.
func hostGuest(uid int) (bool, error) { return guestUID(GuestsDir, uid) }

// guestUID reports whether a file in dir, GuestsDir's files, says uid is
// a guest account's or a subordinate uid taken from one.
func guestUID(dir string, uid int) (bool, error) {
	des, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, de := range des {
		b, err := os.ReadFile(filepath.Join(dir, de.Name())) // #nosec G304 -- the agent's own folder.
		if err != nil {
			continue
		}
		if m, ok := parseMark(b); ok && m.holds(uid) {
			return true, nil
		}
	}
	return false, nil
}
