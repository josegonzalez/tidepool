package commands

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/audit/auditapi"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/metrics"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/ui"
)

// ShutdownTimeout is how long the server waits for requests in flight
// after it is told to stop. It is shorter than cli-skeleton's grace
// period, which exits the process when it runs out, so the store still
// closes cleanly, and than Docker's default 10 seconds before SIGKILL.
const ShutdownTimeout = command.DefaultGracePeriod - 2*time.Second

// JobsShutdownTimeout is the job queue's jobs.Options.ShutdownTimeout. A
// draining queue waits that long for handlers, cancels them, and waits as
// long again, so twice it fits within ShutdownTimeout, which runs at the
// same time. jobs.DefaultShutdownTimeout (30s) would outlast cli-skeleton's
// grace period.
const JobsShutdownTimeout = ShutdownTimeout / 2

// databaseFile is the database's name in storage.data_dir (PRD §9).
const databaseFile = "tidepool.db"

// ServerCommand runs the control server.
type ServerCommand struct {
	command.Meta

	configPath string

	// Seams for tests; zero values mean the real thing.
	stdout    io.Writer
	lookupEnv config.LookupEnv
	listen    func(network, addr string) (net.Listener, error)
	notify    func(c chan<- os.Signal, sig ...os.Signal)
	clock     clock.Clock
	// queueHook sees the job queue before it runs, to register kinds.
	queueHook func(q *jobs.Queue)
}

// Name returns the command's name.
func (c *ServerCommand) Name() string { return "server" }

// Synopsis returns a one-line description of the command.
func (c *ServerCommand) Synopsis() string { return "Run the control server" }

// Help returns the command's help text.
func (c *ServerCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *ServerCommand) Examples() []command.Example {
	app := c.AppName()
	return []command.Example{
		{Description: "Run the server with /data/tidepool.yml and the environment", Command: fmt.Sprintf("%s %s", app, c.Name())},
		{Description: "Run the server with another configuration file", Command: fmt.Sprintf("%s %s --config ./tidepool.yml", app, c.Name())},
	}
}

// Arguments returns the command's positional arguments: none.
func (c *ServerCommand) Arguments() []command.Argument { return []command.Argument{} }

// AutocompleteArgs completes no arguments.
func (c *ServerCommand) AutocompleteArgs() complete.Predictor { return complete.PredictNothing }

// FlagSet returns the command's flags.
func (c *ServerCommand) FlagSet() *flag.FlagSet {
	f := c.Meta.FlagSet(c.Name(), command.FlagSetClient)
	f.StringVar(&c.configPath, "config", "", "configuration file (default "+config.DefaultPath+", which may be missing)")
	c.EnvFlag(f, "config")
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *ServerCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(
		c.Meta.AutocompleteFlags(command.FlagSetClient),
		complete.Flags{"--config": complete.PredictFiles("*.yml")},
	)
}

// Run runs the command.
func (c *ServerCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		return c.run(c.Context)
	})
}

// run starts the server and blocks until ctx ends (the first SIGINT or
// SIGTERM, through cli-skeleton) and the server has shut down.
func (c *ServerCommand) run(ctx context.Context) error {
	c.defaults()
	level := slog.LevelInfo
	if c.IsDebug() {
		level = slog.LevelDebug
	}
	// Structured JSON logs on stdout (PRD §8.5).
	logger := slog.New(slog.NewJSONHandler(c.stdout, &slog.HandlerOptions{Level: level}))

	// Take SIGHUP first, so one sent while the server starts is held for
	// the reload loop instead of killing the process.
	hup := make(chan os.Signal, 1)
	c.notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	mgr, err := config.NewManager(c.configPath, c.lookupEnv)
	if err != nil {
		return command.NewUserError(err.Error(), "Fix the configuration file or the TIDEPOOL_* environment variables, then start the server again.")
	}
	cfg := mgr.Current()
	logger.Info("starting tidepool", slog.String("version", c.Version()), slog.Any("config", cfg))

	dataDir := cfg.Storage.DataDir
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("creating the data directory: %w", err)
	}
	st, err := store.Open(ctx, filepath.Join(dataDir, databaseFile), store.WithClock(c.clock))
	if err != nil {
		return err
	}
	defer func() {
		if err := st.Close(); err != nil {
			logger.Error("closing the database", slog.String("error", err.Error()))
		}
	}()

	// The web UI's templates and static files are embedded; they are
	// checked here, before the server listens.
	webUI, err := ui.New(ui.Options{Logger: logger})
	if err != nil {
		return err
	}

	var ls server.Listeners
	if ls.HTTP, err = c.listen("tcp", cfg.Server.HTTPListen); err != nil {
		return fmt.Errorf("listening on server.http_listen: %w", err)
	}
	if cfg.Server.MetricsEnabled() {
		if ls.Metrics, err = c.listen("tcp", cfg.Server.MetricsListen); err != nil {
			_ = ls.HTTP.Close()
			return fmt.Errorf("listening on server.metrics_listen: %w", err)
		}
	}

	// The audit log (§7.27) records write requests; its admin routes deny
	// every request until sign-in and roles provide an Authorizer.
	rec := audit.New(audit.Options{Store: st, Clock: c.clock, Logger: logger,
		Retention: func() time.Duration { return mgr.Current().Retention.Audit.Std() }})

	srv := server.New(server.Options{
		Config:   mgr.Current,
		Logger:   logger,
		Clock:    c.clock,
		Registry: metrics.NewRegistry(c.Version()),
		Checks: map[string]server.Check{
			"database": server.StoreCheck(st),
		},
		Middleware: []func(http.Handler) http.Handler{auditapi.RecordWrites(rec, mgr.Current)},
		Mount: func(r chi.Router) {
			webUI.Mount(r)
			auditapi.Mount(auditapi.Options{Recorder: rec, Clock: c.clock})(r)
		},
		// The audit export and purge can outlast the request timeout.
		MountStreams: auditapi.MountStreams(auditapi.Options{Recorder: rec, Clock: c.clock}),
	})

	// runCtx ends with ctx, or when Serve fails, and stops the reload loop
	// and the job queue.
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	go server.ReloadOnSignal(runCtx, hup, mgr, logger)

	// The job queue (§9) runs beside the HTTP server. When runCtx ends it
	// stops claiming and drains its handlers while Serve shuts down, and
	// the store closes only after both.
	queue := jobs.New(st, jobs.Options{Clock: c.clock, Logger: logger, ShutdownTimeout: JobsShutdownTimeout})
	if c.queueHook != nil {
		c.queueHook(queue)
	}
	queueDone := make(chan error, 1)
	go func() { queueDone <- queue.Run(runCtx) }()
	auditDone := make(chan struct{})
	go func() { rec.Run(runCtx); close(auditDone) }()
	logger.Info("job queue started")

	err = srv.Serve(runCtx, ls, ShutdownTimeout)
	stop()
	if qerr := <-queueDone; qerr != nil && err == nil {
		err = fmt.Errorf("job queue: %w", qerr)
	}
	logger.Info("job queue stopped")
	<-auditDone
	return err
}

// defaults fills in the seams tests leave unset.
func (c *ServerCommand) defaults() {
	if c.stdout == nil {
		c.stdout = os.Stdout
	}
	if c.lookupEnv == nil {
		c.lookupEnv = os.LookupEnv
	}
	if c.listen == nil {
		c.listen = net.Listen
	}
	if c.notify == nil {
		c.notify = signal.Notify
	}
	if c.clock == nil {
		c.clock = clock.New()
	}
}
