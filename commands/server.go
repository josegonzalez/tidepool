package commands

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/activity/activityapi"
	"github.com/josegonzalez/tidepool/internal/agentbin"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/audit/auditapi"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/auth/authapi"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/dotfiles"
	"github.com/josegonzalez/tidepool/internal/dotfiles/dotfilesapi"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/enroll/enrollapi"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/gateway/gatewayapi"
	"github.com/josegonzalez/tidepool/internal/homecreds"
	"github.com/josegonzalez/tidepool/internal/homecreds/homecredsapi"
	"github.com/josegonzalez/tidepool/internal/homefiles"
	"github.com/josegonzalez/tidepool/internal/homefiles/homefilesapi"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/hostkeys/hostkeysapi"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/hosts/hostsapi"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/keys"
	"github.com/josegonzalez/tidepool/internal/metrics"
	"github.com/josegonzalez/tidepool/internal/mosh"
	"github.com/josegonzalez/tidepool/internal/offboard"
	"github.com/josegonzalez/tidepool/internal/oidc"
	"github.com/josegonzalez/tidepool/internal/oidc/oidcapi"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/pki/pkiapi"
	"github.com/josegonzalez/tidepool/internal/previews"
	"github.com/josegonzalez/tidepool/internal/previews/previewsapi"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providersapi"
	"github.com/josegonzalez/tidepool/internal/providers/script"
	"github.com/josegonzalez/tidepool/internal/providers/tofu"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/quotas/quotasapi"
	"github.com/josegonzalez/tidepool/internal/reconcile"
	"github.com/josegonzalez/tidepool/internal/reconcile/reconcileapi"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/recording/archive"
	"github.com/josegonzalez/tidepool/internal/recording/recordingapi"
	"github.com/josegonzalez/tidepool/internal/recording/search"
	"github.com/josegonzalez/tidepool/internal/runs"
	"github.com/josegonzalez/tidepool/internal/runs/runsapi"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/secretstores"
	"github.com/josegonzalez/tidepool/internal/secretstores/secretstoresapi"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/templates/templatesapi"
	"github.com/josegonzalez/tidepool/internal/terminal"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/tunnel/tunnelapi"
	"github.com/josegonzalez/tidepool/internal/ui"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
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

// DefaultAgentBinariesDir holds the agent binaries the image bundles, as
// linux/<arch>/tidepool (§7.6.4). TIDEPOOL_AGENT_BINARIES_DIR names
// another, for builds outside the image and tests.
const DefaultAgentBinariesDir = "/usr/local/lib/tidepool/agent"

// uiTest, when set, holds what only the browser tests use: routes that
// publish activity entries, and a viewer a test picks with a cookie. It
// is set only in binaries built with the uitest tag (uitest.go), never in
// a release.
var uiTest *uiTestHooks

// uiTestHooks are the browser tests' hooks into the server.
type uiTestHooks struct {
	// routes adds the test routes.
	routes func(feed *activity.Feed, clk clock.Clock, svc *vms.Service, sessions *recording.Service, keys *hostkeys.Service) func(chi.Router)
	// viewer wraps the feed's viewer.
	viewer func(next activity.ViewerFunc) activity.ViewerFunc
	// rules are the access rules of the test routes.
	rules map[string]auth.Rule
	// dial, when set, replaces the gateway's dialer, so the web terminal
	// reaches a shell without an instance.
	dial func(keys *hostkeys.Service, next gateway.Dialer) gateway.Dialer
	// guest, when set, stands in for the agents that make and end the
	// accounts of the users servers are shared with.
	guest func(ctx context.Context, vmID string, req tunnel.GuestRequest) (tunnel.GuestResult, error)
}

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
	// executable is this binary, which mosh-server runs as mosh-attach;
	// os.Executable when nil. moshServer is mosh-server's path, looked
	// up on PATH when empty.
	executable func() (string, error)
	moshServer string
	// sshPort is the port of servers' sshd the gateway dials through
	// their agents; gateway.SSHPort when zero.
	sshPort int
	// hostDirect turns direct logins to registered hosts on (§7.35.4).
	hostDirect bool
	// hashParams are the password hashing costs; zero means the default.
	hashParams auth.HashParams
	// routesHook sees the main router and the agent listener's router
	// and the access rule lookup before the server listens, so a test can
	// check every route has a rule.
	routesHook func(routers []http.Handler, rule func(route string) (auth.Rule, bool))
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

	// The audit log (§7.27) records write requests, and sign-in (§7.26)
	// names their actors; the audit log's admin routes are for admins.
	rec := audit.New(audit.Options{Store: st, Clock: c.clock, Logger: logger,
		Retention: func() time.Duration { return mgr.Current().Retention.Audit.Std() }})
	// Templates (§7.2) come before sign-in, whose permission sets name
	// them; a template created, renamed or deleted checks the names the
	// declared permission sets give again.
	var authSvc *auth.Service
	tplSvc := templates.New(templates.Options{Store: st, Recorder: rec, Config: mgr.Current, Clock: c.clock, Logger: logger,
		Changed: func(ctx context.Context) { authSvc.LogTemplateWarnings(ctx) },
		// A template may have turned sharing off or on (§7.17.1): what
		// the users its servers are shared with have open is checked
		// again.
		SharingChanged: func(ctx context.Context, id string) { authSvc.SharingChanged(ctx, id) }})
	// The SSH host keys of servers and registered hosts (§7.11.7).
	hostKeys := hostkeys.New(hostkeys.Options{Store: st, Recorder: rec, Version: c.Version(), Clock: c.clock, Logger: logger})
	// Set below, before anything asks it.
	var gw *gateway.Server
	hostSvc := hosts.New(hosts.Options{Store: st, Recorder: rec, Config: mgr.Current, Clock: c.clock, Logger: logger, Keys: hostKeys,
		Changed: func(ctx context.Context) { authSvc.LogTemplateWarnings(ctx) },
		Creator: func(ctx context.Context, id string) (hosts.Caller, bool, error) {
			return tokenCreator(ctx, authSvc, id)
		},
		TryName: func(ctx context.Context, h hosts.Host, login string) (bool, error) {
			return gw.TryHostName(ctx, h, login)
		}})
	authOpts := auth.Options{Store: st, Recorder: rec, Config: mgr.Current, Clock: c.clock, HostProfiles: hostProfileRefs(hostSvc),
		Logger: logger, HashParams: c.hashParams, Templates: templateRefs(tplSvc)}
	if uiTest != nil {
		authOpts.Rules = uiTest.rules
	}
	if authSvc, err = auth.New(ctx, authOpts); err != nil {
		return err
	}
	if err := authSvc.Bootstrap(ctx); err != nil {
		return err
	}
	if _, err := tplSvc.SyncConfig(ctx); err != nil {
		return fmt.Errorf("storing the templates the configuration declares: %w", err)
	}
	authSvc.LogTemplateWarnings(ctx)

	// Providers (§7.3) run their calls in working directories under
	// <data_dir>/provider-runs, apart from the scripts, which a crash can
	// leave behind; they are cleared at startup. The environments of
	// database providers are sealed with the key in
	// <data_dir>/keys/provider-env.key, made on first start; the server
	// won't start without it once values are sealed with it. A declared
	// template naming a provider that doesn't exist is logged, and can't
	// be used until it does; a provider templates name can't be deleted.
	// A change of a provider's health is an entry in the activity feed,
	// which admins see.
	//
	// OpenTofu providers (§7.3.2) keep their states in the database,
	// served to OpenTofu on a loopback listener of the state backend's
	// own, with their plugins cached in
	// <data_dir>/provider-cache/tofu. States are encrypted with the key
	// in TIDEPOOL_TOFU_STATE_KEY or the opentofu.state_key_file, made on
	// first start; the server won't start without it once states are
	// encrypted with it. No run outlives the server, so the locks a crash
	// left on states are released.
	runDir := filepath.Join(dataDir, config.ProviderRunsDir)
	if err := os.RemoveAll(runDir); err != nil {
		return fmt.Errorf("clearing the provider run directory: %w", err)
	}
	sealed, err := providers.HasSealedEnv(ctx, st)
	if err != nil {
		return fmt.Errorf("providers: checking for stored variables: %w", err)
	}
	envKey, err := providers.LoadEnvKey(providers.EnvKeyPath(dataDir), sealed)
	if err != nil {
		return err
	}
	encrypted, err := tofu.HasEncryptedState(ctx, st)
	if err != nil {
		return fmt.Errorf("providers: checking for encrypted OpenTofu states: %w", err)
	}
	stateKey, err := tofu.LoadStateKey(cfg.OpenTofu, dataDir, encrypted)
	if err != nil {
		return err
	}
	if err := tofu.ClearLocks(ctx, st); err != nil {
		return fmt.Errorf("providers: releasing OpenTofu state locks: %w", err)
	}
	tofuBackend := tofu.NewBackend(tofu.BackendOptions{Store: st, Clock: c.clock, Logger: logger})
	defer func() { _ = tofuBackend.Close() }()
	newProvider := providerFactory(
		script.Factory(script.Options{RunDir: runDir, LookupEnv: c.lookupEnv, Clock: c.clock}),
		tofu.Factory(tofu.Options{RunDir: runDir, CacheDir: filepath.Join(dataDir, config.ProviderCacheDir, "tofu"),
			OpenTofu: func() config.OpenTofu { return mgr.Current().OpenTofu }, Key: stateKey, Backend: tofuBackend,
			Store: st, LookupEnv: c.lookupEnv, Clock: c.clock,
			// A shutdown can't wait out opentofu.cancel_grace.
			Stopping: ctx.Done()}))
	var feed *activity.Feed
	// vmSvc runs the jobs held for a provider once it recovers (§7.34.4).
	var vmSvc *vms.Service
	provSvc := providers.New(providers.Options{Store: st, Recorder: rec, Config: mgr.Current, Clock: c.clock, Logger: logger,
		New:    newProvider,
		InUse:  tplSvc.UsingProvider,
		EnvKey: envKey,
		// OpenTofu's records are sealed for their resource key, so one a
		// server takes over is sealed again for the server's.
		Rekey: tofu.Rekey(stateKey),
		HealthChanged: func(name string, h providers.Health, err error) {
			if _, ferr := feed.Record(context.WithoutCancel(ctx), providerHealthEntry(name, h, err)); ferr != nil {
				logger.Error("activity: recording a provider's health", slog.String("provider", name), slog.String("error", ferr.Error()))
			}
			if vmSvc != nil {
				vmSvc.ProviderHealthChanged(context.WithoutCancel(ctx), name, h)
			}
		}})
	for _, w := range declaredTemplateWarnings(ctx, tplSvc) {
		logger.Warn("templates: " + w)
	}

	// The SSH CA, the TLS CA and the OIDC signing key (§8.7.1) live in
	// <data_dir>/keys, made on first start; the server won't start when
	// one the database shows in use is missing or replaced. Join tokens
	// and agent certificates (§7.4.4) are exchanged on the agent
	// listener, whose TLS Tidepool ends itself.
	keyring, err := pki.Load(ctx, pki.Options{Source: keys.DirIn(dataDir), Store: st, Clock: c.clock, Recorder: rec,
		Rotation: func() config.Rotation { return mgr.Current().Keys.Rotation },
		Logger:   logger})
	if err != nil {
		return err
	}
	// Agents' tunnels (§7.6.2) close when the certificate they opened
	// with is revoked.
	tunnels := tunnel.NewTunnelHub(tunnel.RegistryOptions{Clock: c.clock, Logger: logger})
	enrollSvc := enroll.New(enroll.Options{Store: st, Recorder: rec, PKI: keyring, Clock: c.clock, Logger: logger,
		Revoked: tunnels.Revoked, Hosts: hostSvc, HostGone: hostSvc.CleanedUp})
	hostSvc.SetTokens(enrollSvc)
	// The OIDC issuer (§7.19.3) is server.public_url, read per request.
	// Servers' owners and templates come from the servers (Lookup,
	// below), and secret stores' audiences with #68; until that is wired
	// no agent gets a token (404 unknown_store).
	issuer, err := oidc.New(oidc.Options{Keys: keyring, Recorder: rec, Clock: c.clock,
		Issuer: func() string { return mgr.Current().Server.PublicURL }})
	if err != nil {
		return err
	}
	warnHTTPIssuer(logger, "", cfg.Server.PublicURL)
	oidcOpts := oidcapi.Options{Issuer: issuer, Logger: logger, Clock: c.clock}
	// A valid configuration's agent endpoint always has a host, which is
	// all AgentTLSConfig needs.
	agentTLS, _ := keyring.AgentTLSConfig(cfg.Server.AgentEndpoint().Hostname())
	agentBins, err := c.agentBinaries(keyring, logger)
	if err != nil {
		return err
	}
	// A rotation (§8.7.4) re-signs the agent binaries when the key that
	// signs them changes, which is when the old TLS CA is retired, and
	// tells every connected agent to read the keys it trusts again when
	// the SSH CA's or the TLS CA's change.
	binSigner := newSignerWatch(keyring.BinarySigner())
	keyring.OnChange(func(name string) {
		if name == pki.OIDCKey {
			return
		}
		if name == pki.TLSCAKey {
			if s, changed := binSigner.swap(keyring.BinarySigner()); changed {
				if err := agentBins.Resign(s); err != nil {
					logger.Error("agent binaries: signing with the rotated TLS CA", slog.String("error", err.Error()))
				}
			}
		}
		go tunnel.RefreshAll(context.WithoutCancel(ctx), tunnels, c.clock, logger)
	})
	// GET /agent/download counts downloads by client address, an IPv6
	// address by its /64, and GET /agent/binary by agent (§7.6.4).
	agentBinOpts := agentbin.HandlerOptions{Store: agentBins, Logger: logger,
		Key: func(r *http.Request) string { return auth.ClientKey(server.ClientIP(r, mgr.Current().Auth.Proxy)) }}

	auditOpts := auditapi.Options{Recorder: rec, Clock: c.clock,
		Authorize: auth.AdminCheck(auditapi.ErrUnauthenticated, auditapi.ErrForbidden)}

	// The events hub carries the activity feed to the event streams
	// (§13.11); closing it at shutdown ends every stream.
	hub := events.New(events.Options{Clock: c.clock})
	feed = activity.New(activity.Options{Store: st, Hub: hub, Clock: c.clock, Logger: logger,
		Retention: func() time.Duration { return mgr.Current().Retention.Activity.Std() }})
	hostSvc.SetFeed(feed)

	// Servers (§7.1, §7.4) are created, started, stopped and terminated
	// by jobs on the queue (§9), which runs beside the HTTP server once
	// it listens. Their agents' bootstraps make them running, and the
	// OIDC issuer names their owners and templates.
	queue := jobs.New(st, jobs.Options{Clock: c.clock, Logger: logger, ShutdownTimeout: JobsShutdownTimeout})
	// Quotas (§7.21) are checked on every create and start, and a sweep
	// every 5 minutes stops the servers of users past a monthly `stop`
	// cap, audited as vm.stop with reason quota.
	quotaSvc := quotas.New(quotas.Options{Store: st, Recorder: rec, Feed: feed, Config: mgr.Current, Clock: c.clock, Logger: logger})
	// A cleanup job that keeps failing alerts admins (§7.34.2).
	queue.OnStuck(func(ctx context.Context, j jobs.Job) {
		if _, ferr := feed.Record(context.WithoutCancel(ctx), stuckJobEntry(j)); ferr != nil {
			logger.Error("activity: recording a stuck job", slog.String("job", j.ID), slog.String("error", ferr.Error()))
		}
	})
	// Users' home credentials (§7.9.6.1) are sealed with the provider
	// environment key, and go only into the plans of their own servers.
	homeCreds := homecreds.New(homecreds.Options{Store: st, Recorder: rec, Key: envKey, Clock: c.clock, Logger: logger,
		Templates: tplSvc.List})
	// Users' home files and archives seed their new homes (§7.9.2.1).
	homeSvc := homefiles.New(homefiles.Options{Store: st, Recorder: rec, Clock: c.clock})
	// Secret stores and users' secret refs (§7.19): where secrets are,
	// never their values, which only the agents fetch. A store's stored
	// credential (§7.19.4) is sealed with the environment key.
	secretSvc := secretstores.New(secretstores.Options{Store: st, Recorder: rec, Config: mgr.Current, Clock: c.clock,
		Templates: tplSvc.SecretStoreUsers, Key: envKey})
	for _, w := range secretStoreWarnings(ctx, secretSvc) {
		logger.Warn("secretstores: " + w)
	}
	// Users' dotfiles settings (§7.20.1), which their servers' agents run.
	dotfilesSvc := dotfiles.New(dotfiles.Options{Store: st, Recorder: rec, Clock: c.clock})
	vmSvc, err = vms.New(ctx, vms.Options{Store: st, Recorder: rec, Feed: feed, Queue: queue, Providers: provSvc,
		Templates: tplSvc, Enroll: enrollSvc, Quotas: quotaSvc, Config: mgr.Current, SSHCAKey: keyring.SSHCAPublicKey,
		Refresh: agentRefresher(tunnels), SyncPush: agentSyncPush(tunnels), Unmount: agentUnmounter(tunnels),
		HomeCredentials: homeCreds.Values, Homes: homeSvc, Secrets: secretSvc,
		HomeApply: agentHomeApplier(tunnels), Dotfiles: dotfilesSvc, DotfilesRun: agentDotfilesRunner(tunnels),
		SecretsRefresh: agentSecretsRefresher(tunnels),
		Clock:          c.clock, Logger: logger})
	if err != nil {
		return err
	}
	oidcOpts.Lookup = oidcLookup(vmSvc)
	oidcOpts.Stores = oidcStores(vmSvc)
	oidcOpts.Sessions, oidcOpts.Recorder = oidcSessions(vmSvc, secretSvc), rec
	quotaSvc.OnStop(func(ctx context.Context, id string) error {
		_, _, err := vmSvc.StopFor(ctx, id, "quota")
		return err
	})
	// Reconciliation (§7.1.4) compares the providers' instances with the
	// servers at startup and every reconcile.interval, in a job.
	reconciler := reconcile.New(reconcile.Options{Store: st, Recorder: rec, Queue: queue, Providers: provSvc, VMs: vmSvc,
		Config: mgr.Current, Clock: c.clock, Logger: logger})

	// Sessions and their recordings (§7.15): the gateway reports every
	// session it proxies, recorded per its server's template under
	// <data_dir>/recordings. Sessions a stopped server left open are
	// closed before the gateway listens. A session that ends with its
	// recording on disk queues the recording for search (§7.30.1).
	// Recordings are archived, deleted and rehydrated by jobs under the
	// retention stored with them (§7.16), the archive script's calls
	// running in working directories under <data_dir>/archive-runs,
	// cleared at startup; a free-space reserve refuses new sessions when
	// the disk runs low.
	if err := os.RemoveAll(filepath.Join(dataDir, archive.RunDir)); err != nil {
		return fmt.Errorf("clearing the archive run directory: %w", err)
	}
	var searchIndex *search.Index
	sessions, err := recording.New(recording.Options{Store: st, Recorder: rec, Feed: feed,
		Finished: func(ctx context.Context, tx *sql.Tx, id string) error { return searchIndex.EnqueueTx(ctx, tx, id) },
		Lookup:   recording.LookupByKind(recording.ServerLookup(vmSvc, tplSvc), hostSvc), DataDir: func() string { return dataDir },
		Retention: func() recording.Retention {
			r := mgr.Current().Retention.Recordings
			return recording.Retention{ArchiveAfter: r.ArchiveAfter.Std(), Local: r.Local.Std(), Archive: r.Archive.Std()}
		}, Config: mgr.Current, Queue: queue, Clock: c.clock, Logger: logger})
	if err != nil {
		return err
	}
	searchIndex, err = search.New(search.Options{Store: st, Sessions: sessions, Queue: queue, Clock: c.clock, Logger: logger})
	if err != nil {
		return err
	}
	if _, err := sessions.Recover(ctx); err != nil {
		return fmt.Errorf("closing the sessions left open: %w", err)
	}
	// Recordings on disk that aren't indexed, as from before search, are
	// queued for it.
	if _, err := searchIndex.Backfill(ctx); err != nil {
		return fmt.Errorf("queueing recordings for search: %w", err)
	}
	// The direct sessions of servers that are gone have no agent to end
	// them (§7.12).
	go sessions.RunDirectSweep(ctx)

	// The SSH gateway (§7.11) takes users by their keys and hops to
	// their servers through the agents' tunnels with certificates from
	// the SSH CA. The SSH user name addresses a server, or opens the menu,
	// and connecting starts or creates a server as connect.on_stopped and
	// connect.on_missing say (§7.1.3, §7.11.2). Disabling a user, deleting
	// a key or unlinking a proxy identity ends the connections they opened.
	// The hop checks each server's SSH host key against the keys its agent
	// reported, or an admin accepted, and refuses any other (§7.11.7).
	// Sessions are limited by their server's template (§7.11.6), and
	// port and agent forwarding by the user's permission sets (§7.11.4).
	// ProxyJump to a user's server is a nested gateway connection, not a
	// port forward (§7.11.2).
	connect := gateway.ConnectOptions{Fleet: vmSvc, Templates: tplSvc, Permissions: authSvc.Permissions,
		User: authSvc.GetUser, Config: mgr.Current, Sharing: authSvc, Hosts: hostSvc, Clock: c.clock, Logger: logger}
	// Shared servers (§7.17.1): a grant gives nothing while the
	// server's template turns sharing off, and a user a server is
	// shared with logs in to an account of their own, which its agent
	// makes before their hop and ends once they may no longer connect.
	authSvc.SetSharingFilter(vmSvc.SharingAllowedIDs)
	guestAgent := gateway.TunnelGuests(tunnels, pki.KindVM)
	if uiTest != nil && uiTest.guest != nil {
		guestAgent = uiTest.guest
	}
	guests := gateway.NewGuestAccounts(gateway.GuestOptions{Store: gateway.ServerGuests{Service: authSvc}, Agent: guestAgent, Clock: c.clock, Logger: logger})
	defer guests.Wait()
	// The users' own accounts on registered hosts (§7.35.3) work the same
	// way. An access that lapses by itself, as an auth proxy's admin
	// role, is noticed within the hour, or as it closes a connection.
	hostAccounts := gateway.NewGuestAccounts(gateway.GuestOptions{
		Store: gateway.HostGuests{Service: hostSvc, Open: func(userID, hostID string) []string { return gw.GrantsInUse(userID, hostID) }},
		Agent: gateway.TunnelGuests(tunnels, pki.KindHost), FullEvery: 60, Clock: c.clock, Logger: logger})
	defer hostAccounts.Wait()
	dial := gateway.TunnelDialer(tunnels, c.sshPort)
	if uiTest != nil && uiTest.dial != nil {
		dial = uiTest.dial(hostKeys, dial)
	}
	// Registered hosts (§7.35): the gateway reaches one through its
	// agent's tunnel, or at the address it resolved and checked.
	dialHost := gateway.HostDialer(tunnels, c.sshPort, hosts.Dialer{}.DialHost)
	if uiTest != nil && uiTest.dial != nil {
		dialHost = func(ctx context.Context, h hosts.Host) (net.Conn, error) {
			return dial(ctx, gateway.Target{Agent: pki.Identity{Kind: pki.KindHost, ID: h.ID}, Name: h.Name})
		}
	}
	// Mosh (§7.13.2): the gateway runs mosh-server itself on
	// server.mosh_udp_ports, with this binary's mosh-attach in its
	// terminal, which connects back for the session's SSH hop.
	moshSvc, err := c.moshService(cfg, logger)
	if err != nil {
		return err
	}
	defer moshSvc.Close()
	gw, _ = gateway.New(gateway.Options{HostKey: keyring.GatewayHostKey(), CA: keyring, Users: authSvc,
		Resolve: gateway.Connector(connect), Jump: gateway.Jumper(connect), Dial: dial, HostKeys: hostKeys,
		ContainerDial: gateway.TunnelContainerDialer(tunnels),
		Allow:         gateway.RequireProxySignIn(authSvc.ProxySignInStale), Recorder: rec, Tap: sessions, Mosh: moshSvc,
		Policy: gateway.PolicyByKind(gateway.ServerPolicy(vmSvc, tplSvc), hostSvc, mgr.Current), Activity: vmSvc, Permissions: authSvc.Permissions,
		Notice: gateway.ServerNotice(vmSvc), LiveChanged: vmSvc.SessionsChanged, Sharing: authSvc, Guest: guests.Ensure,
		Hosts: hostSvc, DialHost: dialHost, HostAccount: hostAccounts.EnsureHost, HostDone: hostAccounts.Check,
		Clock: c.clock, Logger: logger})
	// Non-interactive jobs (§7.31): each runs its command on its own
	// server through the gateway, as the user who started it. The jobs a
	// stopped server left running are followed again once the gateway
	// serves.
	jobCtx, stopJobs := context.WithCancel(ctx)
	defer stopJobs()
	runSvc := runs.New(jobCtx, runs.Options{Store: st, Recorder: rec, Feed: feed, Servers: vmSvc, User: authSvc.GetUser,
		DiskLow: func(ctx context.Context) bool { return sessions.CheckDisk(ctx).Low },
		Open: func(ctx context.Context, r gateway.JobRequest) (runs.Session, error) {
			s, err := gw.OpenJob(ctx, r)
			if err != nil {
				return nil, err
			}
			return s, nil
		},
		Archive: func() (archive.Backend, error) {
			return archive.For(archive.Options{Config: mgr.Current, Clock: c.clock})
		},
		Config: mgr.Current, Clock: c.clock, Logger: logger})
	quotaSvc.OnStopJobs(runSvc.CancelUser)
	authSvc.OnUserDisabled(gw.UserDisabled)
	authSvc.OnUserDisabled(hostTokenRevoker(context.WithoutCancel(ctx), enrollSvc, "creator disabled", logger))
	authSvc.OnKeyDeleted(gw.KeyDeleted)
	authSvc.OnProxyUnlinked(gw.ProxyUnlinked)
	// Whoever held the proxy identity may have made them.
	authSvc.OnProxyUnlinked(hostTokenRevoker(context.WithoutCancel(ctx), enrollSvc, "proxy unlinked", logger))
	authSvc.OnAccessChanged(gw.AccessChanged)
	hostSvc.OnAccess(gw.HostChanged)
	hostSvc.OnAccess(hostAccounts.Check)
	// Direct logins to registered hosts, past the gateway (§7.35.4), stay
	// off until their sessions are recorded.
	if c.hostDirect {
		hostSvc.EnableDirect(hostDirectOptions(keyring, tunnels, authSvc.GetUser, hostAccounts.EnsureHost))
		checkHostDirect(authSvc, hostSvc)
	}
	// A host's agent reads its plan again when how users log in to it may
	// have changed (§7.35.4).
	hostSvc.OnPolicy(hostRefresher(context.WithoutCancel(ctx), tunnels, c.clock, logger))
	authSvc.OnAccessChanged(hostAccounts.AccessChanged)
	authSvc.OnUserDisabled(func(id string) { hostAccounts.AccessChanged([]string{id}) })
	// A host whose pinned keys changed (§7.11.7): connections made with a
	// key that is held back now end, and its agent reads its plan again,
	// which can depend on a pinned key.
	hostKeys.OnChange(hostKeyChanged(context.WithoutCancel(ctx), gw.HostChanged, tunnels, c.clock, logger))
	authSvc.OnAccessChanged(guests.AccessChanged)
	authSvc.OnUserDisabled(func(id string) { guests.AccessChanged([]string{id}) })
	// A server's agent writes its owner's keys for direct access (§7.12),
	// so it reads its plan again when they change.
	direct := directRefresher(context.WithoutCancel(ctx), vmSvc, tunnels, c.clock, logger)
	authSvc.OnKeyAdded(direct)
	authSvc.OnUserDisabled(direct)
	authSvc.OnUserEnabled(direct)
	authSvc.OnKeyDeleted(func(userID, _ string) { direct(userID) })
	// Offboarding (§7.26.2): a disabled user's servers stop at once, and
	// a sweep every 15 minutes deletes their data at its date, after
	// warning admins, unless a hold keeps it.
	offboarder := offboard.New(offboard.Options{Store: st, Recorder: rec, Feed: feed, Servers: vmSvc, Users: authSvc,
		Cleanups: offboardCleanups(), Clock: c.clock, Logger: logger})
	authSvc.OnUserDisabled(offboarder.UserDisabled)
	authSvc.OnProxyUnlinked(direct)
	authSvc.OnAccessChanged(func(ids []string) {
		for _, id := range ids {
			direct(id)
		}
	})
	// Warnings before a server's actions (§7.22) are written into the
	// sessions the gateway carries to it and, by its agent, into its
	// direct sessions. Integrations (§7.32) will send them on here too.
	vmSvc.OnWarning(warningNotifier(gw, tunnels, c.clock, logger))
	// A network home's temporary local stand-in (§7.9.6) is said in the
	// sessions the gateway carries when it happens; the agent says it in
	// its direct sessions itself, and both say it in every new session.
	vmSvc.OnHomeNotice(func(_ context.Context, vmID, msg string) { gw.Notify(vmID, msg) })

	// The web UI's templates and static files are embedded; they are
	// checked here, before the server listens. The feed's routes read as
	// the signed-in user (feedViewer).
	viewer := activity.ViewerFunc(feedViewer)
	if uiTest != nil {
		viewer = uiTest.viewer(viewer)
	}
	clientIP := func(r *http.Request) string { return server.ClientIP(r, mgr.Current().Auth.Proxy) }
	// HTTP previews (§7.18) are served on the preview domain, apart from
	// the UI and the API, through the servers' tunnels. A private
	// preview's host has a cookie of its own, made from the UI session.
	previewSvc := previews.New(previews.Options{Store: st, Recorder: rec, Feed: feed, Servers: vmSvc.Get, Versions: tplSvc.Version,
		Config: mgr.Current, Dial: previews.TunnelDialer(tunnels), Traffic: vmSvc.PreviewTraffic, Sessions: previewsapi.Sessions{Auth: authSvc},
		Shared: func(ctx context.Context, userID, vmID string) (bool, error) {
			a, err := authSvc.ServerAccess(ctx, userID, vmID)
			return a.Shared, err
		},
		Key: authSvc.PreviewKey, ClientIP: clientIP, Left: server.ClientLeft, Secure: authSvc.SecureCookies,
		HTTPS: func(r *http.Request) bool { return server.RequestHTTPS(r, mgr.Current().Auth.Proxy) }, Clock: c.clock, Logger: logger})
	jobRoutes := runsapi.New(runsapi.Options{Service: runSvc, Permissions: authSvc.Permissions, ClientIP: clientIP, Clock: c.clock})
	// A user who lost access to a server loses its private previews'
	// open requests at once (§7.18.2).
	authSvc.OnAccessChanged(func(ids []string) { previewSvc.AccessChanged(context.WithoutCancel(ctx), ids) })
	authSvc.OnUserDisabled(func(id string) { previewSvc.AccessChanged(context.WithoutCancel(ctx), []string{id}) })
	// Set once the gateway's port is open, before the pages are served.
	var sshLn net.Listener
	webUI, err := ui.New(ui.Options{Logger: logger, Feed: feed, Clock: c.clock, Viewer: viewer, ClientIP: clientIP, Auth: authSvc,
		Templates: tplSvc, Providers: provSvc, Audit: rec, Config: mgr.Current, VMs: vmSvc, Permissions: authSvc.Permissions,
		Reconcile: reconciler, Quotas: quotaSvc, Keys: keyring, Sessions: sessions, Jobs: runSvc, Search: searchIndex, HostKeys: hostKeys, Hosts: hostSvc, HomeCredentials: homeCreds,
		Homes: homeSvc, Secrets: secretSvc, Dotfiles: dotfilesSvc, Offboard: offboarder, Terminal: true, Live: gw, Previews: previewSvc,
		AgentURL: func() string { return mgr.Current().Server.AgentEndpoint().String() }, CAPEM: keyring.TLSCAPEM,
		Gateway: func(requestHost string) (string, int, bool) {
			gw, status := gatewayapi.Address(mgr.Current(), requestHost, func() int { return listenPort(sshLn) })
			return gw.Host, gw.Port, status == http.StatusOK
		}})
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
	if ls.Agent, err = c.listen("tcp", cfg.Server.AgentListen); err != nil {
		_ = ls.HTTP.Close()
		if ls.Metrics != nil {
			_ = ls.Metrics.Close()
		}
		return fmt.Errorf("listening on server.agent_listen: %w", err)
	}
	ls.AgentTLS = agentTLS
	sshLn, err = c.listen("tcp", cfg.Server.SSHListen)
	if err != nil {
		for _, l := range []net.Listener{ls.HTTP, ls.Metrics, ls.Agent} {
			if l != nil {
				_ = l.Close()
			}
		}
		return fmt.Errorf("listening on server.ssh_listen: %w", err)
	}

	srv := server.New(server.Options{
		Config:   mgr.Current,
		Logger:   logger,
		Clock:    c.clock,
		Registry: metrics.NewRegistry(c.Version()),
		Checks: map[string]server.Check{
			"database": server.StoreCheck(st),
		},
		// Write requests are recorded first, so the entry of one that
		// sign-in refuses names it too.
		Middleware: []func(http.Handler) http.Handler{auditapi.RecordWrites(rec, mgr.Current), authSvc.Middleware},
		Hosts:      []server.Host{{Label: "preview", Match: previewSvc.Claims, Handler: previewSvc.Handler()}},
		Mount: func(r chi.Router) {
			webUI.Mount(r)
			authapi.Mount(authapi.Options{Service: authSvc, Config: mgr.Current})(r)
			pkiapi.Mount(pkiapi.Options{PKI: keyring, Logger: logger})(r)
			templatesapi.Mount(templatesapi.Options{Service: tplSvc, Permissions: authSvc.Permissions, Logger: logger})(r)
			hostsapi.Mount(hostsapi.Options{Service: hostSvc, Keys: hostKeys, Permissions: authSvc.Permissions, Logger: logger,
				AgentURL: func() string { return mgr.Current().Server.AgentEndpoint().String() }, CAPEM: keyring.TLSCAPEM})(r)
			providersapi.Mount(providersapi.Options{Service: provSvc})(r)
			homecredsapi.Mount(homecredsapi.Options{Service: homeCreds, Templates: tplSvc.List})(r)
			vmsapi.Mount(vmsapi.Options{Service: vmSvc, Permissions: authSvc.Permissions, Previews: previewsapi.ListJSON(previewSvc),
				Sharing: authSvc})(r)
			previewsapi.Mount(previewsapi.Options{Service: previewSvc, Servers: vmSvc})(r)
			vmsapi.MountVolumes(vmsapi.Options{Service: vmSvc, Permissions: authSvc.Permissions})(r)
			vmsapi.MountPools(vmSvc)(r)
			jobRoutes.Mount(r)
			homefilesapi.Mount(homefilesapi.Options{Service: homeSvc, Logger: logger})(r)
			dotfilesapi.Mount(dotfilesapi.Options{Service: dotfilesSvc, Logger: logger})(r)
			secretstoresapi.Mount(secretstoresapi.Options{Service: secretSvc, Logger: logger})(r)
			quotasapi.Mount(quotasapi.Options{Service: quotaSvc})(r)
			recordingapi.Mount(recordingapi.Options{Service: sessions, Index: searchIndex, Permissions: authSvc.Permissions})(r)
			reconcileapi.Mount(reconcileapi.Options{Service: reconciler, HostKeys: hostKeys, Hosts: hostSvc})(r)
			hostkeysapi.Mount(hostkeysapi.Options{Service: hostKeys, VMs: vmSvc})(r)
			gatewayapi.Mount(gatewayapi.Options{Config: mgr.Current, Port: func() int { return listenPort(sshLn) }})(r)
			auditapi.Mount(auditOpts)(r)
			oidcapi.Mount(oidcOpts)(r)
			if uiTest != nil {
				uiTest.routes(feed, c.clock, vmSvc, sessions, hostKeys)(r)
			}
		},
		// The audit export and purge can outlast the request timeout, and
		// the event streams last until the client leaves.
		MountStreams: func(r chi.Router) {
			// Signing out, disabling the user, changing their role or
			// password, or evicting the session ends its streams.
			r.Use(authSvc.TrackStreams)
			auditapi.MountStreams(auditOpts)(r)
			activityapi.MountStreams(activityapi.Options{Feed: feed, Viewer: viewer, ClientIP: clientIP})(r)
			vmsapi.MountStreams(vmsapi.StreamOptions{Service: vmSvc})(r)
			jobRoutes.MountStreams(r)
			// A recording's export bundle streams from the archive too.
			recordingapi.MountStreams(recordingapi.StreamOptions{Service: sessions, Signer: keyring.GatewayHostKey,
				PublicURL: func() string { return mgr.Current().Server.PublicURL }, Permissions: authSvc.Permissions,
				Clock: c.clock, Logger: logger})(r)
			// The web terminal takes the gateway's path to the server.
			terminal.Mount(terminal.Options{Servers: vmSvc.Get, Hosts: hostSvc.Access, ClientIP: clientIP, KeepAlive: authSvc.KeepAlive, Clock: c.clock, Logger: logger,
				Open: func(ctx context.Context, r gateway.WebRequest) (terminal.Session, error) {
					s, err := gw.OpenWeb(ctx, r)
					if err != nil {
						return nil, err
					}
					return s, nil
				},
				// Live view and joins (§7.17.2) take the gateway's too.
				Join: func(ctx context.Context, r gateway.JoinRequest) (terminal.Watcher, error) {
					w, err := gw.Join(ctx, r)
					if err != nil {
						return nil, err
					}
					return w, nil
				}})(r)
			webUI.MountStreams(r)
			agentbin.Mount(agentBinOpts)(r)
		},
		// The agent listener has no proxy in front, so the client
		// address is the peer's.
		AgentMiddleware: []func(http.Handler) http.Handler{
			agentbin.VersionHeader(c.Version()),
			rec.Middleware(audit.MiddlewareOptions{
				ClientIP:  func(r *http.Request) string { return server.ClientIP(r, config.AuthProxy{}) },
				RequestID: server.RequestID,
			}),
			authSvc.AgentGate(enrollapi.Authenticator(enrollSvc)),
		},
		MountAgent: func(r chi.Router) {
			enrollapi.Mount(enrollapi.Options{Service: enrollSvc, Logger: logger, Clock: c.clock})(r)
			oidcapi.MountAgent(oidcOpts)(r)
			hostsapi.MountAgent(hostSvc, logger)(r)
			trust := func() ([]string, []byte) { return keyring.SSHCAPublicKeys(), keyring.TLSCAPEM() }
			vmsapi.MountAgent(vmsapi.AgentOptions{Service: vmSvc, Logger: logger, Trust: trust, Forwarding: forwardingOf(authSvc),
				DirectAllowed: directAllowed(authSvc), Host: hostsapi.AgentPlan(hostSvc, trust, logger)})(r)
			recordingapi.MountAgent(recordingapi.AgentOptions{Service: sessions, Clock: c.clock, Logger: logger})(r)
			vmsapi.MountSync(vmsapi.SyncOptions{Service: vmSvc, Clock: c.clock, Logger: logger})(r)
		},
		MountAgentStreams: func(r chi.Router) {
			tunnelapi.Mount(tunnelapi.Options{Service: enrollSvc, Hub: tunnels, Recorder: rec, Version: c.Version(), Logger: logger,
				Messages: hostsapi.AgentMessages(hostSvc, agentMessages(vmsapi.AgentMessages(vmSvc), hostkeysapi.AgentMessages(hostKeys))),
				Opened:   agentOpened(hostSvc, vmsapi.AgentOpened(vmSvc, logger), guests, hostAccounts, logger)})(r)
			agentbin.MountAgent(agentbin.HandlerOptions{Store: agentBins, Logger: logger, Key: agentKey})(r)
		},
	})

	if c.routesHook != nil {
		c.routesHook([]http.Handler{srv.Handler(), srv.AgentHandler()}, authSvc.RuleFor)
	}

	// runCtx ends with ctx, or when Serve fails, and stops the reload loop
	// and the job queue.
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	go server.ReloadOnSignal(runCtx, hup, reloadNotifier{mgr: mgr, after: func(old, next *config.Config) []string {
		warnHTTPIssuer(logger, old.Server.PublicURL, next.Server.PublicURL)
		authSvc.ConfigReloaded(runCtx, old, next)
		provSvc.ConfigReloaded(old, next)
		hostSvc.ConfigReloaded()
		return append(afterReload(runCtx, tplSvc, authSvc), secretStoreWarnings(runCtx, secretSvc)...)
	}}, logger)

	// The job queue (§9) runs beside the HTTP server. When runCtx ends it
	// stops claiming and drains its handlers while Serve shuts down, and
	// the store closes only after both.
	if c.queueHook != nil {
		c.queueHook(queue)
	}
	go gw.RunHostSweep(runCtx)
	go hostSvc.RunGrants(runCtx)
	go hostSvc.RunDirect(runCtx)
	go hostSvc.RunHealth(runCtx, gateway.ReadHostKey(hosts.Dialer{Timeout: hosts.CheckDialTimeout}.DialHost))
	queueDone := make(chan error, 1)
	go func() { queueDone <- queue.Run(runCtx) }()
	auditDone := make(chan struct{})
	go func() { rec.Run(runCtx); close(auditDone) }()
	feedDone := make(chan struct{})
	go func() { feed.Run(runCtx); close(feedDone) }()
	authDone := make(chan struct{})
	go func() { authSvc.Run(runCtx); close(authDone) }()
	enrollDone := make(chan struct{})
	go func() { enrollSvc.Run(runCtx); close(enrollDone) }()
	reconcileDone := make(chan struct{})
	go func() { reconciler.Run(runCtx); close(reconcileDone) }()
	// The idle and lifetime timers (§7.7) run their actions through the
	// queue's stop and terminate jobs.
	timersDone := make(chan struct{})
	go func() { vmSvc.RunTimers(runCtx); close(timersDone) }()
	// Templates may have their servers' secrets fetched again on an
	// interval (§7.19.2).
	secretsDone := make(chan struct{})
	go func() { vmSvc.RunSecretsRefreshes(runCtx); close(secretsDone) }()
	quotasDone := make(chan struct{})
	go func() { quotaSvc.Run(runCtx); close(quotasDone) }()
	// Degraded providers are probed every minute, and failed, stuck and
	// offline servers are looked for every 30 seconds (§7.34).
	probesDone := make(chan struct{})
	go func() { vmSvc.RunProbes(runCtx); close(probesDone) }()
	failuresDone := make(chan struct{})
	go func() { vmSvc.RunFailureChecks(runCtx); close(failuresDone) }()
	// Warm pools (§7.5) are refilled every minute.
	poolsDone := make(chan struct{})
	go func() { vmSvc.RunPools(runCtx); close(poolsDone) }()
	// Scheduled snapshots and data volume expiry (§7.29).
	snapshotsDone := make(chan struct{})
	go func() { vmSvc.RunSnapshots(runCtx); close(snapshotsDone) }()
	expiryDone := make(chan struct{})
	go func() { vmSvc.RunExpiry(runCtx); close(expiryDone) }()
	// Sync homes whose presigned URLs expired unmeasured are measured
	// every minute (§7.9.5).
	syncSweepDone := make(chan struct{})
	go func() { vmSvc.RunSyncSweep(runCtx); close(syncSweepDone) }()
	offboardDone := make(chan struct{})
	go func() { offboarder.Run(runCtx); close(offboardDone) }()
	// The recording retention sweep runs hourly, and the disk reserve
	// is watched every 10 seconds (§7.16).
	retentionDone := make(chan struct{})
	go func() { sessions.RunRetention(runCtx); close(retentionDone) }()
	diskDone := make(chan struct{})
	go func() { sessions.RunDiskWatch(runCtx); close(diskDone) }()
	// The requests open through previews are checked against who may
	// still have them (§7.18.2).
	previewsDone := make(chan struct{})
	go func() { previewSvc.Run(runCtx); close(previewsDone) }()
	// The guest accounts are checked against their users' access as the
	// server starts, and the ones not yet ended tried again (§7.17.1).
	guestsDone := make(chan struct{})
	go func() {
		hostsDone := make(chan struct{})
		go func() { hostAccounts.Run(runCtx); close(hostsDone) }()
		guests.Run(runCtx)
		<-hostsDone
		close(guestsDone)
	}()
	// Streams end when the hub closes, so the HTTP server's shutdown
	// doesn't wait for SSE clients to leave.
	go func() { <-runCtx.Done(); stopJobs(); hub.Close(); tunnels.Close() }()
	// Jobs that aren't final are followed again, and the hourly sweep
	// deletes expired job output and artifacts.
	if err := runSvc.Recover(runCtx); err != nil {
		logger.Error("following the jobs again", "error", err.Error())
	}
	runsDone := make(chan struct{})
	go func() { runSvc.Run(runCtx); runSvc.Wait(); close(runsDone) }()
	logger.Info("job queue started")
	// The gateway serves beside the HTTP server; its failing stops the
	// server like the HTTP listeners failing does.
	moshDone := make(chan error, 1)
	go func() {
		// Mosh's socket failing stops the server like the gateway
		// failing does, rather than refusing every bootstrap from then
		// on as if the gateway were stopping.
		merr := moshSvc.Serve(runCtx)
		if merr != nil {
			logger.Error("mosh: accepting mosh-attach connections failed; stopping", slog.String("error", merr.Error()))
			stop()
		}
		moshDone <- merr
	}()
	gwDone := make(chan error, 1)
	go func() {
		gerr := gw.Serve(runCtx, sshLn)
		if gerr != nil {
			stop()
		}
		gwDone <- gerr
	}()

	err = srv.Serve(runCtx, ls, ShutdownTimeout)
	stop()
	if gerr := <-gwDone; gerr != nil && err == nil {
		err = gerr
	}
	if merr := <-moshDone; merr != nil && err == nil {
		err = merr
	}
	if qerr := <-queueDone; qerr != nil && err == nil {
		err = fmt.Errorf("job queue: %w", qerr)
	}
	logger.Info("job queue stopped")
	<-auditDone
	// The gateway's connections, closed as it stopped, may have
	// queued failures after the recorder's last flush.
	rec.Flush()
	<-feedDone
	<-authDone
	<-enrollDone
	<-reconcileDone
	<-timersDone
	<-secretsDone
	// The gateway's sessions have closed: their activity is kept for the
	// idle timers after the restart.
	if ferr := vmSvc.FlushActivity(context.Background()); ferr != nil {
		logger.Error("recording the gateway's last activity", "error", ferr.Error())
	}
	<-quotasDone
	<-runsDone
	<-probesDone
	<-failuresDone
	<-poolsDone
	<-snapshotsDone
	<-expiryDone
	<-syncSweepDone
	<-offboardDone
	<-retentionDone
	<-diskDone
	<-previewsDone
	<-guestsDone
	return err
}

// agentOpened tells the servers (next) or the registered hosts, and then
// their guest accounts, about a tunnel an agent opened: the accounts
// revoked while a server's agent was away are ended (§7.17.1), and so for
// a host's (§7.35.3).
func agentOpened(hostSvc *hosts.Service, next func(ctx context.Context, agent pki.Identity, h tunnel.Hello), guests, hostAccounts *gateway.GuestAccounts,
	logger *slog.Logger) func(context.Context, pki.Identity, tunnel.Hello) {
	note := hostsapi.AgentOpened(hostSvc, logger, next)
	return func(ctx context.Context, agent pki.Identity, h tunnel.Hello) {
		note(ctx, agent, h)
		if agent.Kind == pki.KindVM {
			guests.TunnelOpened(agent.ID)
		} else {
			hostAccounts.TunnelOpened(agent.ID)
		}
	}
}

// agentHomeApplier asks a server's agent to apply its owner's home seed
// through its tunnel (§7.9.2.1).
func agentHomeApplier(tunnels *tunnel.Hub) vms.HomeApplier {
	return func(ctx context.Context, vmID string, prev *homeseed.Preview) (homeseed.Result, error) {
		return tunnel.HomeApplyAgent(ctx, tunnels, pki.Identity{Kind: pki.KindVM, ID: vmID}, prev)
	}
}

// agentDotfilesRunner asks a server's agent to run its owner's dotfiles
// again through its tunnel (§7.20.1).
func agentDotfilesRunner(tunnels *tunnel.Hub) vms.DotfilesRunner {
	return func(ctx context.Context, vmID string, run int64) (vms.AgentAnswer, error) {
		return dotfilesState(tunnel.DotfilesAgent(ctx, tunnels, pki.Identity{Kind: pki.KindVM, ID: vmID}, run))
	}
}

// agentSecretsRefresher asks a server's agent to fetch its secrets
// again through its tunnel (§7.19.2).
func agentSecretsRefresher(tunnels *tunnel.Hub) vms.SecretsRefresher {
	return func(ctx context.Context, vmID string, run int64) (vms.AgentAnswer, error) {
		return secretsState(tunnel.SecretsAgent(ctx, tunnels, pki.Identity{Kind: pki.KindVM, ID: vmID}, run))
	}
}

// secretsState is an agent's answer on a secrets stream as the service
// takes it: a lost answer is told from a refusal, and an agent too old
// to take the stream says so.
func secretsState(ans tunnel.DotfilesAnswer, err error) (vms.AgentAnswer, error) {
	switch {
	case errors.Is(err, tunnel.ErrSecretsUnanswered):
		return vms.AgentAnswer{State: vms.DotfilesIdle}, fmt.Errorf("%w: %w", vms.ErrSecretsUnanswered, err)
	case errors.Is(err, tunnel.ErrRefused):
		return vms.AgentAnswer{State: vms.DotfilesIdle}, errors.New("its version can't refresh secrets; upgrade it")
	}
	return dotfilesState(ans, err)
}

// dotfilesState is an agent's answer on a dotfiles stream as the
// service takes it. An answer that was lost is told from a refusal: the
// agent may have started the run.
func dotfilesState(ans tunnel.DotfilesAnswer, err error) (vms.AgentAnswer, error) {
	switch {
	case errors.Is(err, tunnel.ErrDotfilesUnanswered):
		return vms.AgentAnswer{State: vms.DotfilesIdle}, fmt.Errorf("%w: %w", vms.ErrDotfilesUnanswered, err)
	case err != nil:
		return vms.AgentAnswer{State: vms.DotfilesIdle}, err
	case ans.Started:
		return vms.AgentAnswer{State: vms.DotfilesStarted}, nil
	case ans.Busy:
		return vms.AgentAnswer{State: vms.DotfilesTaken}, nil
	}
	return vms.AgentAnswer{State: vms.DotfilesIdle, Ended: ans.Ended, Status: ans.Status}, nil
}

// agentRefresher returns the function that tells a server's agent to
// read its plan again through its tunnel, as a claimed pool server's
// must (§7.5). An agent without a tunnel reads it when its tunnel opens.
func agentRefresher(tunnels *tunnel.Hub) func(ctx context.Context, vmID string) error {
	return func(ctx context.Context, vmID string) error {
		t, ok := tunnels.Get(pki.Identity{Kind: pki.KindVM, ID: vmID})
		if !ok {
			return nil
		}
		return t.Refresh(ctx)
	}
}

// agentSyncPush asks a server's agent to push its sync home through its
// tunnel (§7.9.5).
func agentSyncPush(tunnels *tunnel.Hub) func(ctx context.Context, vmID string) error {
	return func(ctx context.Context, vmID string) error {
		return tunnel.SyncPushAgent(ctx, tunnels, pki.Identity{Kind: pki.KindVM, ID: vmID})
	}
}

// moshService is the gateway's mosh (§7.13.2): mosh-server on
// server.mosh_udp_ports, bound to the gateway's listen address when it
// names one, running this binary's mosh-attach.
func (c *ServerCommand) moshService(cfg *config.Config, logger *slog.Logger) (*mosh.Service, error) {
	self := c.executable
	if self == nil {
		self = os.Executable
	}
	bin, err := self()
	if err != nil {
		return nil, fmt.Errorf("finding the tidepool binary for mosh: %w", err)
	}
	return mosh.New(mosh.Options{Ports: cfg.Server.MoshUDPPorts, Bind: moshBind(cfg.Server.SSHListen),
		Server: c.moshServer, Attach: []string{bin, "mosh-attach"}, Clock: c.clock, Logger: logger})
}

// moshBind is the address mosh-server binds to: the host of the
// gateway's listen address when it is an IP other than the unspecified
// one, and every address otherwise.
func moshBind(listen string) string {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return ""
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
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
	if c.sshPort == 0 {
		c.sshPort = gateway.SSHPort
	}
}

// feedViewer names the signed-in user to the activity feed, or refuses
// with activity.ErrUnauthenticated when nobody is signed in, so the feed's
// routes show no entries (sign-in's middleware refuses such requests
// first).
func feedViewer(r *http.Request) (activity.Viewer, error) {
	p := auth.FromContext(r.Context())
	if p == nil {
		return activity.Viewer{}, activity.ErrUnauthenticated
	}
	return activity.Viewer{ID: p.User.ID, Admin: p.ActsAsAdmin()}, nil
}

// listenPort is the port ln listens on, for GET /api/gateway.
func listenPort(ln net.Listener) int {
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	n, _ := strconv.Atoi(port)
	return n
}

// reloadNotifier reloads the configuration through mgr and, when the
// reload succeeds, tells after what changed, so access that depends on
// the configuration is checked again.
type reloadNotifier struct {
	mgr *config.Manager
	// after returns warnings for the reload's result.
	after func(old, next *config.Config) []string
}

func (r reloadNotifier) Reload() (config.ReloadResult, error) {
	old := r.mgr.Current()
	res, err := r.mgr.Reload()
	if err == nil {
		res.Warnings = append(res.Warnings, r.after(old, r.mgr.Current())...)
	}
	return res, err
}

// afterReload stores the templates the reloaded configuration declares
// and returns the warnings of the reload: template names the declared
// permission sets give that no template has, and a failure to store the
// templates, which leaves the previous versions in effect.
// warnHTTPIssuer warns when public_url, the OIDC issuer, becomes an
// http URL: at startup (old is empty) or on a reload that changes it.
// AWS, GCP and Azure accept identity tokens only from https issuers.
func warnHTTPIssuer(logger *slog.Logger, old, next string) {
	if old == next {
		return
	}
	if u, err := url.Parse(next); err == nil && u.Scheme == "http" {
		logger.Warn("oidc: server.public_url is http, and AWS, GCP and Azure accept identity tokens only from an https issuer")
	}
}

func afterReload(ctx context.Context, tpl *templates.Service, authSvc *auth.Service) []string {
	var warnings []string
	if _, err := tpl.SyncConfig(ctx); err != nil {
		warnings = append(warnings, "storing the templates the configuration declares failed: "+err.Error())
	}
	// A declared template may have turned sharing off or on (§7.17.1):
	// once its new version is stored, what the grants on its servers
	// give is checked again.
	authSvc.SharingChanged(ctx)
	warnings = append(warnings, declaredTemplateWarnings(ctx, tpl)...)
	refs, err := authSvc.CheckTemplateRefs(ctx)
	if err != nil {
		return append(warnings, "checking the permission sets' templates and host profiles failed: "+err.Error())
	}
	return append(warnings, refs...)
}

// secretStoreWarnings are the secret stores' problems (§7.19.2), such as
// a store that templates or users' refs name and the configuration no
// longer declares, for the log at startup and a reload's result.
func secretStoreWarnings(ctx context.Context, svc *secretstores.Service) []string {
	problems, err := svc.Problems(ctx)
	if err != nil {
		return []string{"checking the secret stores failed: " + err.Error()}
	}
	out := make([]string, len(problems))
	for i, p := range problems {
		out[i] = p.Msg
		if !p.Missing {
			out[i] = "the secret store " + p.Store + ": " + p.Msg
		}
	}
	return out
}

// declaredTemplateWarnings names each template the configuration
// declares that can't be used, with its problems, such as a provider the
// file doesn't declare.
func declaredTemplateWarnings(ctx context.Context, tpl *templates.Service) []string {
	list, err := tpl.List(ctx)
	if err != nil {
		return []string{"listing the templates failed: " + err.Error()}
	}
	var out []string
	for _, t := range list {
		if t.Source == templates.SourceConfig && len(t.Problems) > 0 {
			out = append(out, fmt.Sprintf("the declared template %q can't be used: %s", t.Name, strings.Join(t.Problems, "; ")))
		}
	}
	return out
}

// templateRefs lists the templates for sign-in's permission sets.
func templateRefs(tpl *templates.Service) func(ctx context.Context) ([]auth.TemplateRef, error) {
	return func(ctx context.Context) ([]auth.TemplateRef, error) {
		refs, err := tpl.Refs(ctx)
		out := make([]auth.TemplateRef, len(refs))
		for i, r := range refs {
			out[i] = auth.TemplateRef{ID: r.ID, Name: r.Name, Hidden: r.Hidden}
		}
		return out, err
	}
}

// hostProfileRefs lists the host profiles for the profile names
// permission sets give.
func hostProfileRefs(h *hosts.Service) func(ctx context.Context) ([]auth.TemplateRef, error) {
	return func(ctx context.Context) ([]auth.TemplateRef, error) {
		refs, err := h.ProfileRefs(ctx)
		out := make([]auth.TemplateRef, len(refs))
		for i, r := range refs {
			out[i] = auth.TemplateRef{ID: r.ID, Name: r.Name}
		}
		return out, err
	}
}

// providerFactory makes each provider with the factory of its type.
func providerFactory(scripts, modules providers.Factory) providers.Factory {
	return func(d config.Provider) (providers.Provider, error) {
		if d.Type == config.ProviderTypeOpenTofu {
			return modules(d)
		}
		return scripts(d)
	}
}

// oidcStores is the OIDC issuer's lookup of a secret store's audience
// for a server (§7.19.3): ErrUnknownStore for a store that doesn't
// exist and for one no secret ref of the server's template version or
// of its owner names, so an agent can't learn which stores exist.
func oidcStores(svc *vms.Service) oidcapi.StoreAudience {
	return func(ctx context.Context, srv oidcapi.Server, name string) (string, error) {
		aud, ok, err := svc.SecretStoreAudience(ctx, srv.ID, name)
		if err != nil {
			return "", err
		}
		if !ok {
			return "", oidcapi.ErrUnknownStore
		}
		return aud, nil
	}
}

// oidcSessions logs in to a secret store with its stored credential for
// a server's agent (§7.19.4): ErrUnknownStore for a store that doesn't
// exist, that the server doesn't use, or that holds no credential, all
// alike. An aws store's role gets the user and template as session
// tags.
func oidcSessions(svc *vms.Service, stores *secretstores.Service) oidcapi.StoreSession {
	return func(ctx context.Context, srv oidcapi.Server, name string) (secrets.StoreSession, error) {
		st, ok, err := svc.SecretStoreFor(ctx, srv.ID, name)
		if err != nil {
			return secrets.StoreSession{}, err
		}
		if !ok || !st.StoredCredential {
			return secrets.StoreSession{}, oidcapi.ErrUnknownStore
		}
		sess, err := stores.Session(ctx, st.Name, secrets.SessionTags{User: srv.User, Template: srv.Template, Server: srv.ID})
		if errors.Is(err, secretstores.ErrNoCredential) {
			// Removed since the server's refs were read.
			return secrets.StoreSession{}, oidcapi.ErrUnknownStore
		}
		return sess, err
	}
}

// oidcLookup is the OIDC issuer's lookup of a server: its owner's
// username and its template's name, or ErrUnknownServer for one that
// doesn't exist, is terminating or terminated, or whose owner is
// disabled.
func oidcLookup(svc *vms.Service) oidcapi.Lookup {
	return func(ctx context.Context, id string) (oidcapi.Server, error) {
		o, err := svc.Lookup(ctx, id)
		if errors.Is(err, vms.ErrUnknown) {
			return oidcapi.Server{}, oidcapi.ErrUnknownServer
		}
		if err != nil {
			return oidcapi.Server{}, err
		}
		return oidcapi.Server{ID: id, User: o.Username, Template: o.Template}, nil
	}
}

// providerHealthEntry is the activity feed's entry for a change of a
// provider's health (§7.3.4): the system's, on no one's server, so
// admins see it.
func providerHealthEntry(name string, h providers.Health, err error) activity.Entry {
	e := activity.Entry{Kind: activity.KindLifecycle, Action: "provider.healthy", TargetType: "provider",
		TargetID: name, TargetName: name, Summary: "healthy again"}
	if h == providers.HealthDegraded {
		e.Action, e.Summary = "provider.degraded", "degraded"
		if err != nil {
			e.Summary += ": " + err.Error()
		}
	}
	return e
}

// offboardCleanups are what offboarding deletes at the date besides the
// servers' data: the user's home credentials (§7.9.6.1) and their home
// files and archives (§7.9.2.1), their secret refs (§7.19.2) and their
// dotfiles settings (§7.20.1).
func offboardCleanups() []offboard.Cleanup {
	return []offboard.Cleanup{{Name: "home_creds", Run: func(ctx context.Context, tx *sql.Tx, userID string) (any, error) {
		names, err := homecreds.DeleteUserTx(ctx, tx, userID)
		if names == nil {
			return nil, err
		}
		return names, err
	}}, {Name: "home_files", Run: func(ctx context.Context, tx *sql.Tx, userID string) (any, error) {
		n, err := homefiles.DeleteUserTx(ctx, tx, userID)
		if err != nil || n == (homefiles.Deleted{}) {
			return nil, err
		}
		return map[string]int{"files": n.Files, "archives": n.Archives}, nil
	}}, {Name: "refs", Run: func(ctx context.Context, tx *sql.Tx, userID string) (any, error) {
		names, err := secretstores.DeleteUserTx(ctx, tx, userID)
		if len(names) == 0 {
			return nil, err
		}
		return names, err
	}}, {Name: "dotfiles", Run: func(ctx context.Context, tx *sql.Tx, userID string) (any, error) {
		had, err := dotfiles.DeleteUserTx(ctx, tx, userID)
		if err != nil || !had {
			return nil, err
		}
		return true, nil
	}}}
}

// stuckJobEntry is the activity feed's alert for a cleanup job that keeps
// failing (§7.34.2): the system's, on no one's server, so admins see it.
func stuckJobEntry(j jobs.Job) activity.Entry {
	summary := fmt.Sprintf("stuck  %s failed %d attempts in a row", j.Kind, j.Attempts)
	if j.State == jobs.StateFailed {
		summary = "stuck  " + j.Kind + " failed for good"
	}
	if j.Error != "" {
		summary += ": " + j.Error
	}
	return activity.Entry{Kind: activity.KindJob, Action: "job.stuck", TargetType: "job", TargetID: j.ID, TargetName: j.Kind,
		Summary: summary}
}

// agentBinaries loads the agent binaries the server serves (§7.6.4),
// signed with the TLS CA's key: the image's, or those in
// TIDEPOOL_AGENT_BINARIES_DIR, with the server's own executable for its
// architecture when the folder has none.
func (c *ServerCommand) agentBinaries(keyring *pki.PKI, logger *slog.Logger) (*agentbin.Store, error) {
	dir, ok := c.lookupEnv("TIDEPOOL_AGENT_BINARIES_DIR")
	if !ok || dir == "" {
		dir = DefaultAgentBinariesDir
	}
	o := agentbin.Options{Dir: dir, Version: c.Version(), Signer: keyring.BinarySigner(), Logger: logger}
	if runtime.GOOS == "linux" {
		o.SelfArch = runtime.GOARCH
		o.Self, _ = os.Executable()
	}
	return agentbin.Load(o)
}

// agentKey is the agent a download of GET /agent/binary counts against;
// the agent gate lets only an accepted certificate through.
func agentKey(r *http.Request) string {
	a, _ := enrollapi.AgentFrom(r.Context())
	return a.Identity.String()
}

// forwardingOf is what a user may forward over direct SSH, as through
// the gateway (§7.11.4): everything for an admin, and what their
// permission sets allow otherwise.
func forwardingOf(authSvc *auth.Service) func(ctx context.Context, userID string) (bool, bool, error) {
	return func(ctx context.Context, userID string) (bool, bool, error) {
		u, err := authSvc.GetUser(ctx, userID)
		if err != nil {
			return false, false, err
		}
		if u.Role == auth.RoleAdmin {
			return true, true, nil
		}
		p, err := authSvc.Permissions(ctx, userID)
		return p.PortForwarding, p.AgentForwarding, err
	}
}

// directAllowed is whether a user may log in to their servers directly:
// not when the gateway refuses their keys for a stale proxy sign-in
// (§7.26.3).
func directAllowed(authSvc *auth.Service) func(ctx context.Context, userID string) (bool, error) {
	return func(ctx context.Context, userID string) (bool, error) {
		u, err := authSvc.GetUser(ctx, userID)
		if err != nil {
			return false, err
		}
		return !authSvc.ProxySignInStale(u), nil
	}
}

// hostRefresher returns the function that has the agent of a registered
// host, or of every one for "", read its plan again.
func hostRefresher(ctx context.Context, tunnels *tunnel.Hub, clk clock.Clock, log *slog.Logger) func(hostID string) {
	return func(hostID string) {
		var ids []pki.Identity
		for _, t := range tunnels.All() {
			if id := t.Agent; id.Kind == pki.KindHost && (hostID == "" || id.ID == hostID) {
				ids = append(ids, id)
			}
		}
		if len(ids) > 0 {
			go tunnel.RefreshAgents(ctx, tunnels, ids, clk, log)
		}
	}
}

// hostKeyChanged returns the function called when the SSH host keys pinned
// for a machine changed: for a registered host, checkConns checks the
// connections to it, and its agent reads its plan again.
func hostKeyChanged(ctx context.Context, checkConns func(hostID string), tunnels *tunnel.Hub, clk clock.Clock,
	log *slog.Logger) func(pki.Identity) {
	return func(id pki.Identity) {
		if id.Kind != pki.KindHost {
			return
		}
		checkConns(id.ID)
		tunnel.RefreshAgents(ctx, tunnels, []pki.Identity{id}, clk, log)
	}
}

// directRefresher returns the function that tells the agents of a
// user's servers to read their plans again, for the keys they write for
// direct access (§7.12). It returns at once; a list of the user's
// servers that fails is tried again after 1, 2 and 4 seconds, then
// logged, and the agents read their plans within planEvery anyway.
func directRefresher(ctx context.Context, vmSvc *vms.Service, tunnels *tunnel.Hub, clk clock.Clock, log *slog.Logger) func(userID string) {
	return directRefresherOf(ctx, vmSvc.List, tunnels, clk, log)
}

// directRefresherOf is directRefresher with list listing the servers.
func directRefresherOf(ctx context.Context, list func(context.Context, vms.Filter) ([]vms.VM, error), tunnels *tunnel.Hub,
	clk clock.Clock, log *slog.Logger) func(userID string) {
	return func(userID string) {
		go func() {
			var servers []vms.VM
			var err error
			for wait := time.Second; ; wait *= 2 {
				if servers, err = list(ctx, vms.Filter{OwnerID: userID}); err == nil || wait > 4*time.Second {
					break
				}
				select {
				case <-ctx.Done():
					return
				case <-clk.After(wait):
				}
			}
			if err != nil {
				log.Error("vms: listing a user's servers to refresh their direct access", slog.String("user", userID),
					slog.String("error", err.Error()))
				return
			}
			list := servers
			ids := make([]pki.Identity, len(list))
			for i, v := range list {
				ids[i] = pki.Identity{Kind: pki.KindVM, ID: v.ID}
			}
			tunnel.RefreshAgents(ctx, tunnels, ids, clk, log)
		}()
	}
}

// noticeTimeout bounds asking an agent to write a notice.
const noticeTimeout = 15 * time.Second

// agentUnmounter returns the function that asks a server's agent to
// unmount its network home through its tunnel (§7.9.6).
func agentUnmounter(tunnels *tunnel.Hub) vms.Unmounter {
	return func(ctx context.Context, vmID string, req vms.UnmountRequest) (string, error) {
		// Plain structs, maps and byte slices always marshal.
		acct, _ := json.Marshal(vmsapi.AccountJSON(req.Account))
		home, _ := json.Marshal(vmsapi.NetworkHomeJSON(req.Home))
		out, err := tunnel.UnmountAgent(ctx, tunnels, pki.Identity{Kind: pki.KindVM, ID: vmID},
			tunnel.UnmountRequest{Account: acct, NetworkHome: home})
		switch {
		case errors.Is(err, tunnel.ErrNoTunnel):
			return "", vms.ErrNoAgent
		case errors.Is(err, tunnel.ErrRefused):
			return "", fmt.Errorf("the agent's version can't unmount a network home: %w", err)
		}
		return out, err
	}
}

// warningNotifier writes a warning a server was sent into its sessions:
// the gateway's, and its direct sessions through its agent. An agent
// without a tunnel, or of a version without notices, is skipped.
func warningNotifier(gw interface{ Notify(vmID, msg string) int }, tunnels *tunnel.Hub, clk clock.Clock, log *slog.Logger) func(context.Context, vms.VM, vms.Warning) {
	return func(ctx context.Context, v vms.VM, w vms.Warning) {
		msg := w.Message(v.Name, clk.Now())
		// The gateway writes in the background; the agent may take up to
		// noticeTimeout, which the timer check doesn't wait for.
		gw.Notify(v.ID, msg)
		go func() {
			ctx, cancel := context.WithTimeout(ctx, noticeTimeout)
			defer cancel()
			err := tunnel.NoticeAgent(ctx, tunnels, pki.Identity{Kind: pki.KindVM, ID: v.ID}, msg)
			switch {
			case err == nil, errors.Is(err, tunnel.ErrNoTunnel):
			case errors.Is(err, tunnel.ErrRefused):
				log.Debug("vms: a server's agent doesn't take notices", slog.String("vm", v.ID))
			default:
				log.Warn("vms: telling a server's agent of a warning", slog.String("vm", v.ID), slog.String("error", err.Error()))
			}
		}()
	}
}

// hostTokenRevoker revokes the unused host join tokens of a user for the
// reason, as when the user was disabled.
func hostTokenRevoker(ctx context.Context, tokens *enroll.Service, reason string, log *slog.Logger) func(userID string) {
	return func(id string) {
		if _, err := tokens.RevokeHostTokensBy(ctx, id, reason); err != nil {
			log.Error("revoking a user's host join tokens", slog.String("user", id), slog.String("reason", reason), slog.String("error", err.Error()))
		}
	}
}

// tokenCreator is the maker of a host join token as they are now, for
// hosts.Options.Creator: false for one who is gone or disabled.
func tokenCreator(ctx context.Context, a *auth.Service, id string) (hosts.Caller, bool, error) {
	u, err := a.GetUser(ctx, id)
	if errors.Is(err, auth.ErrNotFound) || (err == nil && u.Disabled()) {
		return hosts.Caller{}, false, nil
	}
	if err != nil {
		return hosts.Caller{}, false, err
	}
	perms, err := a.Permissions(ctx, id)
	return hosts.Caller{UserID: id, Admin: a.StillAdmin(u), Perms: perms, Login: vms.Login(u.Username, u.UID), UID: u.UID, GID: u.GID}, err == nil, err
}

// agentMessages is every control message type the packages handle.
func agentMessages(sets ...map[string]tunnel.MessageType) map[string]tunnel.MessageType {
	out := map[string]tunnel.MessageType{}
	for _, s := range sets {
		maps.Copy(out, s)
	}
	return out
}
