package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// The agent's offline action (§7.6.6): when it hasn't reached the control
// server for the template's offline grace, and the action is stop, it
// powers the machine off from inside, so a server nobody can manage
// doesn't run on. The plan's offline settings are kept in the state
// directory, so an agent that restarts while offline still knows them;
// the grace counts again from the restart.

const (
	// offlineFile keeps the plan's offline settings.
	offlineFile = "offline.json"
	// poweroffTimeout bounds the poweroff command.
	poweroffTimeout = time.Minute
)

// offliner tracks how long the agent has been without the control server
// and takes the offline action once the grace passes.
type offliner struct {
	sys System
	dir string
	clk clock.Clock
	log *slog.Logger
	// isManaged reports whether a service manager is PID 1, which then
	// powers the machine off.
	isManaged func() bool

	mu sync.Mutex
	// plan is the offline settings; zero grace takes no action.
	plan gen.AgentOfflinePlan
	// connected is set while a tunnel is open; since is when the agent
	// last had the control server, or started.
	connected bool
	since     time.Time
	// fired is set once the action ran.
	fired bool
}

func newOffliner(sys System, dir string, clk clock.Clock, log *slog.Logger, isManaged func() bool) *offliner {
	o := &offliner{sys: sys, dir: dir, clk: clk, log: log, isManaged: isManaged, since: clk.Now()}
	if b, err := sys.ReadFile(o.path()); err == nil {
		var p gen.AgentOfflinePlan
		if json.Unmarshal(b, &p) == nil {
			o.plan = p
		}
	}
	return o
}

func (o *offliner) path() string { return filepath.Join(o.dir, offlineFile) }

// set takes the plan's offline settings, keeping them for a restart.
func (o *offliner) set(p *gen.AgentOfflinePlan) {
	var plan gen.AgentOfflinePlan
	if p != nil {
		plan = *p
	}
	o.mu.Lock()
	same := o.plan == plan
	o.plan = plan
	o.mu.Unlock()
	if same {
		return
	}
	b, _ := json.Marshal(plan)
	if err := o.sys.WriteFile(o.path(), b, 0o600); err != nil {
		o.log.Warn("agent: saving the offline settings failed", slog.String("error", err.Error()))
	}
}

// up records that a tunnel opened, and down that it closed.
func (o *offliner) up() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.connected, o.since = true, o.clk.Now()
}

func (o *offliner) down() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.connected, o.since = false, o.clk.Now()
}

// due reports whether the offline action runs now: the action is stop,
// no tunnel is open, and the grace has passed since the agent last had
// the control server. It runs once.
func (o *offliner) due() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.fired || o.connected || o.plan.Action != gen.AgentOfflinePlanActionStop || o.plan.GraceSeconds <= 0 {
		return false
	}
	grace := time.Duration(o.plan.GraceSeconds) * time.Second
	if o.clk.Now().Sub(o.since) < grace {
		return false
	}
	o.fired = true
	return true
}

// poweroff powers the machine off from inside: with poweroff when a
// service manager is PID 1, and otherwise, as in a container, by sending
// PID 1 SIGTERM, which stops the container.
func (o *offliner) poweroff(ctx context.Context) {
	o.log.Warn("agent: the control server has been unreachable past the offline grace; powering the server off")
	if o.isManaged() {
		cctx, cancel := context.WithTimeout(ctx, poweroffTimeout)
		defer cancel()
		var out strings.Builder
		if err := o.sys.Run(cctx, &out, "poweroff"); err == nil {
			return
		} else {
			o.log.Warn("agent: poweroff failed; signalling PID 1", slog.String("error", err.Error()),
				slog.String("output", out.String()))
		}
	}
	if err := o.sys.Signal(1, syscall.SIGTERM); err != nil {
		o.log.Error("agent: powering the server off failed", slog.String("error", err.Error()))
	}
}
