package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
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
	// HomeUnmounted is a network home the agent couldn't mount again
	// after the server restarted outside Tidepool, as by a reboot, under
	// home_network.unreachable fail: there is no run to fail, so the
	// server keeps running without its home until the agent mounts it.
	HomeUnmounted = "unmounted"
)

// UnmountTimeout bounds asking the agent to unmount a network home: its
// unmount script's run, and how long a terminate keeps the agent's
// certificate for it.
const UnmountTimeout = 2 * time.Minute

// LocalHomeMessage is the warning of a server whose network home
// couldn't be mounted.
const LocalHomeMessage = "your network home couldn't be mounted, so this server has a temporary home on its own disk; " +
	"what you save in it isn't in your network home"

// UnmountedHomeMessage is the warning of a server whose network home
// couldn't be mounted again after it restarted outside Tidepool.
const UnmountedHomeMessage = "your network home isn't mounted: the server restarted, and the agent couldn't mount it again; " +
	"don't save files in your home until it is, as they land on the server's own disk; a stop and start tries again"

// NetworkHomePlan is how a server's agent mounts its network home.
type NetworkHomePlan struct {
	// Home is the home's path, where the mount script mounts it.
	Home          string
	MountScript   string
	UnmountScript string
	// Local gives the server a temporary home on its own disk when the
	// mount script fails its last attempt, rather than failing.
	Local bool
	// Credentials name the owner's home credentials the template needs
	// (§7.9.6.1), and Values are those of them the owner has set: never
	// logged, and only ever in the plan or unmount request of a server
	// the owner owns.
	Credentials []string
	Values      map[string][]byte
	// Mode is the server's current home mode: HomeNetwork, HomeLocal or
	// HomeUnmounted, "" before its first mount.
	Mode string
}

// HomeCredentials returns the user's home credentials of the names, the
// ones set (homecreds.Service.Values).
type HomeCredentials func(ctx context.Context, userID string, names []string) (map[string][]byte, error)

// networkHomePlan is the server's network home plan, nil when the
// template's home isn't a network home.
func networkHomePlan(set config.TemplateSettings, login string) *NetworkHomePlan {
	if set.Home.Mode != "network" {
		return nil
	}
	return &NetworkHomePlan{Home: "/home/" + login, MountScript: set.HomeNetwork.MountScript,
		UnmountScript: set.HomeNetwork.UnmountScript, Local: set.HomeNetwork.Unreachable == "local",
		Credentials: slices.Clone(set.HomeNetwork.Credentials)}
}

// fillNetworkHome adds the owner's credentials and the server's home
// mode to a network home plan.
func (s *Service) fillNetworkHome(ctx context.Context, nh *NetworkHomePlan, ownerID, mode string) error {
	if nh == nil {
		return nil
	}
	if mode == HomeNetwork || mode == HomeLocal || mode == HomeUnmounted {
		nh.Mode = mode
	}
	nh.Values = map[string][]byte{}
	if len(nh.Credentials) == 0 || s.homeCreds == nil {
		return nil
	}
	vals, err := s.homeCreds(ctx, ownerID, nh.Credentials)
	if err != nil {
		return fmt.Errorf("reading the owner's home credentials: %w", err)
	}
	// Values set before a template named them all may hold more than a
	// plan can carry: none go, and the mount says they aren't set.
	total := 0
	for _, v := range vals {
		total += len(v)
	}
	if total > config.MaxHomeCredentialBytes {
		s.log.Error("vms: a network home's credentials are over the plan's limit; sending none",
			slog.String("owner", ownerID), slog.Int("bytes", total))
		return nil
	}
	nh.Values = vals
	return nil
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
// server, "" for none: the warning of a temporary local home, or of a
// network home that isn't mounted (§7.9.6).
func (s *Service) HomeNotice(ctx context.Context, vmID string) string {
	var mode string
	if err := s.st.ReadDB().QueryRowContext(ctx, `SELECT home_mode FROM vms WHERE id = ?`, vmID).Scan(&mode); err != nil {
		return ""
	}
	return homeMessage(mode)
}

// homeMessage is the warning of a home mode, "" for none.
func homeMessage(mode string) string {
	switch mode {
	case HomeLocal:
		return LocalHomeMessage
	case HomeUnmounted:
		return UnmountedHomeMessage
	}
	return ""
}

// HomeReport is what the agent says of a network home it mounted again
// outside a bootstrap run, at a tunnel open after the server restarted
// without Tidepool starting it (§7.9.6): the home it now has
// (HomeNetwork, HomeLocal or HomeUnmounted) and the mount's output or
// error.
type HomeReport struct {
	Home   string
	Detail string
	// Tunnel names the tunnel the report came through, as
	// HomeTunnelOpened was told.
	Tunnel any
}

// MaxHomeLines bounds the progress log lines home reports write between
// two bootstrap runs, as MaxRunLines bounds a run's.
const MaxHomeLines = 10

// ReportHome records a HomeReport: the server's home mode, and a line in
// its progress log when it changed, at most MaxHomeLines until the next
// bootstrap run. Each tunnel open of the server's agent may report once;
// other reports are dropped, as is one
// from a server that isn't running or has no network home. An unknown
// home is ErrBadReport. A home that needs a warning is said in the
// sessions open on the server.
func (s *Service) ReportHome(ctx context.Context, id string, r HomeReport) error {
	if r.Home != HomeNetwork && r.Home != HomeLocal && r.Home != HomeUnmounted {
		return ErrBadReport
	}
	if r.Tunnel == nil || !s.homeOpen.CompareAndDelete(id, r.Tunnel) {
		return nil
	}
	detail := Printable(r.Detail, MaxDetail)
	changed := false
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		changed = false
		var state State
		var mode string
		var lines int
		err := tx.QueryRowContext(ctx, `SELECT state, home_mode, home_lines FROM vms WHERE id = ?`, id).Scan(&state, &mode, &lines)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if state != StateRunning || (mode != HomeNetwork && mode != HomeLocal && mode != HomeUnmounted) || mode == r.Home {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE vms SET home_mode = ? WHERE id = ?`, r.Home, id); err != nil {
			return err
		}
		changed = true
		if lines >= MaxHomeLines {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE vms SET home_lines = home_lines + 1 WHERE id = ?`, id); err != nil {
			return err
		}
		msg := map[string]string{
			HomeNetwork:   "the server restarted outside Tidepool; the agent mounted the network home again",
			HomeLocal:     "the server restarted outside Tidepool, and the network home couldn't be mounted again: a temporary home on the server's own disk",
			HomeUnmounted: "the server restarted outside Tidepool, and the network home couldn't be mounted again; a stop and start tries again",
		}[r.Home]
		if detail != "" {
			msg += ":\n" + detail
		}
		return s.eventTx(ctx, tx, id, "home", msg)
	})
	if err == nil && changed {
		if msg := homeMessage(r.Home); msg != "" {
			s.homeNotice(ctx, id, msg)
		}
	}
	return err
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
// script, through its tunnel, with the request, and returns the end of
// the script's output. It answers ErrNoAgent when the agent isn't
// connected.
type Unmounter func(ctx context.Context, vmID string, req UnmountRequest) (string, error)

// UnmountRequest is what an agent needs to unmount a network home, sent
// with the request so an agent that restarted, and whose plan is gone
// as the server is terminating, still can: the owner's account and the
// network home's plan, credentials included.
type UnmountRequest struct {
	Account Account
	Home    *NetworkHomePlan
}

// unmountRequest builds the server's UnmountRequest, whatever its state.
// A server whose template version has no network home answers a nil
// Home.
func (s *Service) unmountRequest(ctx context.Context, id string) (UnmountRequest, error) {
	var (
		username, ownerID, tplID, mode string
		uid, gid, tplVersion           int
	)
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT coalesce(u.username, ''), coalesce(u.uid, 0), coalesce(u.gid, 0), v.owner_id,
		v.template_id, v.template_version, v.home_mode FROM vms v LEFT JOIN users u ON u.id = v.owner_id WHERE v.id = ?`, id).
		Scan(&username, &uid, &gid, &ownerID, &tplID, &tplVersion, &mode)
	if err != nil {
		return UnmountRequest{}, err
	}
	ver, err := s.tpls.Version(ctx, tplID, tplVersion)
	if err != nil {
		return UnmountRequest{}, err
	}
	login := Login(username, uid)
	req := UnmountRequest{Account: Account{Login: login, UID: uid, GID: gid}, Home: networkHomePlan(ver.Settings, login)}
	return req, s.fillNetworkHome(ctx, req.Home, ownerID, mode)
}

// ErrNoAgent means the server's agent isn't connected.
var ErrNoAgent = errors.New("vms: the server's agent isn't connected")

// networkHome reports whether the server has a network home, mounted,
// in its temporary stand-in or not mounted. One that can't be read
// counts as one, so the unmount is tried and its outcome logged.
func (s *Service) networkHome(ctx context.Context, id string) bool {
	var mode string
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT home_mode FROM vms WHERE id = ?`, id).Scan(&mode)
	return err != nil || mode == HomeNetwork || mode == HomeLocal || mode == HomeUnmounted
}

// unmountHome asks the server's agent to unmount its network home before
// a stop or terminate, within limit, and says how it went in the
// progress log. It never fails the stop or terminate: an agent that
// isn't connected, an error and a timeout are only logged.
func (s *Service) unmountHome(ctx context.Context, v VM, limit time.Duration) {
	if s.unmount == nil || limit <= 0 || !s.networkHome(ctx, v.ID) {
		return
	}
	// The request is read before the limit starts, which bounds only the
	// agent's work.
	req, err := s.unmountRequest(ctx, v.ID)
	if err != nil {
		s.event(ctx, v.ID, "home", "the network home wasn't unmounted: its settings couldn't be read")
		s.log.Error("vms: reading a network home's settings", slog.String("vm", v.ID), slog.String("error", err.Error()))
		return
	}
	if req.Home == nil {
		return
	}
	uctx, cancel := context.WithTimeout(ctx, min(limit, UnmountTimeout))
	defer cancel()
	out, err := s.unmount(uctx, v.ID, req)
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
