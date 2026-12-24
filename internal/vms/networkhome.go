package vms

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
)

// Network homes (§7.9.6). A template whose home.mode is network mounts
// the owner's home with its own scripts rather than a volume: the
// agent's network_mount step, after the setup script and before the
// account, runs the mount script as root at every boot, and the stop
// and terminate jobs ask the agent to run the unmount script before
// the provider stops or destroys the instance. Every server of the
// owner mounts the same home, so concurrent servers share it live
// (home.second_server doesn't apply). A network home isn't a Tidepool
// volume: it isn't made, attached or counted toward storage.
//
// When the mount script fails its last attempt, the template's
// home_network.unreachable decides: fail fails the bootstrap, as any
// step does, and local gives the server a temporary home on its own
// disk. The agent reports which home it got on the step's success, and
// the server's home mode follows (HomeNetwork or HomeLocal): a local
// home is said in the progress log, in every session (HomeNotice, and
// the agent's own for direct sessions), into the sessions open when it
// happens (OnHomeNotice), and on the server's page.

// StepNetworkMount mounts a network home, before the account is made.
const StepNetworkMount = "network_mount"

// Network home modes (vms.home_mode).
const (
	// HomeNetwork is a network home the template's mount script mounts.
	HomeNetwork = "network"
	// HomeLocal is a network home's temporary stand-in on the server's
	// own disk, as its mount script failed at the last boot.
	HomeLocal = "local"
)

// UnmountTimeout bounds asking the agent to unmount a network home: its
// unmount script's run, and how long a terminate keeps the agent's
// certificate for it.
const UnmountTimeout = 2 * time.Minute

// LocalHomeMessage is the warning of a server whose network home
// couldn't be mounted.
const LocalHomeMessage = "your network home couldn't be mounted, so this server has a temporary home on its own disk; " +
	"what you save in it isn't in your network home"

// NetworkHomePlan is how a server's agent mounts its network home.
type NetworkHomePlan struct {
	// Home is the home's path, where the mount script mounts it.
	Home          string
	MountScript   string
	UnmountScript string
	// Local gives the server a temporary home on its own disk when the
	// mount script fails its last attempt, rather than failing.
	Local bool
}

// networkHomePlan is the server's network home plan, nil when the
// template's home isn't a network home.
func networkHomePlan(set config.TemplateSettings, login string) *NetworkHomePlan {
	if set.Home.Mode != "network" {
		return nil
	}
	return &NetworkHomePlan{Home: "/home/" + login, MountScript: set.HomeNetwork.MountScript,
		UnmountScript: set.HomeNetwork.UnmountScript, Local: set.HomeNetwork.Unreachable == "local"}
}

// networkHomeMode is the home mode a create of the template gives its
// server before its first boot: HomeNetwork for a network home, else "",
// which the volumes decide.
func networkHomeMode(set config.TemplateSettings) string {
	if set.Home.Mode == "network" {
		return HomeNetwork
	}
	return ""
}

// networkHomeTx records the home the server's network_mount step got,
// in its report's transaction: its home mode, and a progress log line
// when it changed. It reports whether the server now has a temporary
// local home it didn't have.
func (s *Service) networkHomeTx(ctx context.Context, tx *sql.Tx, id, home string) (bool, error) {
	var cur string
	if err := tx.QueryRowContext(ctx, `SELECT home_mode FROM vms WHERE id = ?`, id).Scan(&cur); err != nil {
		return false, err
	}
	if cur == home {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE vms SET home_mode = ? WHERE id = ?`, home, id); err != nil {
		return false, err
	}
	if home == HomeLocal {
		return true, s.eventTx(ctx, tx, id, "home", "a temporary home on the server's own disk: the network home couldn't be mounted, "+
			"and what is saved in it isn't in the network home")
	}
	if cur == HomeLocal {
		return false, s.eventTx(ctx, tx, id, "home", "the network home is mounted again; the temporary home's files stay under it "+
			"on the server's disk until it is terminated")
	}
	return false, nil
}

// HomeNotice returns the line written into each new session on the
// server, "" for none: the warning of a temporary local home (§7.9.6).
func (s *Service) HomeNotice(ctx context.Context, vmID string) string {
	var mode string
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT home_mode FROM vms WHERE id = ?`, vmID).Scan(&mode)
	if err != nil || mode != HomeLocal {
		return ""
	}
	return LocalHomeMessage
}

// homeHooks are the functions told of a notice about a server's home.
type homeHooks struct {
	mu  sync.Mutex
	fns []func(ctx context.Context, vmID, msg string)
}

// OnHomeNotice adds a function told when a server's home becomes a
// temporary local one, with the warning: the gateway and the server's
// agent write it into the sessions open on the server (§7.9.6). Each is
// called in turn after the step's report is recorded, so one that may
// block must hand the work to a goroutine of its own.
func (s *Service) OnHomeNotice(fn func(ctx context.Context, vmID, msg string)) {
	s.homeNoticed.mu.Lock()
	defer s.homeNoticed.mu.Unlock()
	s.homeNoticed.fns = append(s.homeNoticed.fns, fn)
}

// homeNotice tells the OnHomeNotice functions of msg.
func (s *Service) homeNotice(ctx context.Context, vmID, msg string) {
	s.homeNoticed.mu.Lock()
	fns := slices.Clone(s.homeNoticed.fns)
	s.homeNoticed.mu.Unlock()
	for _, fn := range fns {
		fn(ctx, vmID, msg)
	}
}

// Unmounter asks a server's agent to run its network home's unmount
// script, through its tunnel, and returns the end of the script's output.
// It answers ErrNoAgent when the agent isn't connected.
type Unmounter func(ctx context.Context, vmID string) (string, error)

// ErrNoAgent means the server's agent isn't connected.
var ErrNoAgent = errors.New("vms: the server's agent isn't connected")

// networkHome reports whether the server has a network home, mounted or
// in its temporary stand-in. One that can't be read counts as one, so
// the unmount is tried and its outcome logged.
func (s *Service) networkHome(ctx context.Context, id string) bool {
	var mode string
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT home_mode FROM vms WHERE id = ?`, id).Scan(&mode)
	return err != nil || mode == HomeNetwork || mode == HomeLocal
}

// unmountHome asks the server's agent to unmount its network home before
// a stop or terminate, within limit, and says how it went in the
// progress log. It never fails the stop or terminate: an agent that
// isn't connected, an error and a timeout are only logged.
func (s *Service) unmountHome(ctx context.Context, v VM, limit time.Duration) {
	if s.unmount == nil || limit <= 0 || !s.networkHome(ctx, v.ID) {
		return
	}
	uctx, cancel := context.WithTimeout(ctx, min(limit, UnmountTimeout))
	defer cancel()
	out, err := s.unmount(uctx, v.ID)
	switch {
	case errors.Is(err, ErrNoAgent):
		s.event(ctx, v.ID, "home", "the agent isn't connected, so the network home wasn't unmounted")
	case err != nil:
		if uctx.Err() != nil {
			s.event(ctx, v.ID, "home", "unmounting the network home ran out of time; going on")
			return
		}
		s.event(ctx, v.ID, "home", "unmounting the network home failed; going on: "+Printable(err.Error(), MaxDetail))
	case out != "":
		s.event(ctx, v.ID, "home", "the network home is unmounted:\n"+Printable(out, MaxDetail))
	default:
		s.event(ctx, v.ID, "home", "the network home is unmounted")
	}
}

// holdsAgentForUnmount reports whether a terminate keeps the server's
// agent certificate until its job has asked the agent to unmount the
// network home (§7.4.5, §7.9.6): only a network home's, and only when an
// unmounter is set. A timer revokes it UnmountTimeout later whatever
// happens, and so does the job.
func (s *Service) holdsAgentForUnmount(ctx context.Context, v VM) bool {
	return s.unmount != nil && s.networkHome(ctx, v.ID)
}
