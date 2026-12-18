// Package tofu runs OpenTofu module providers (PRD §7.3.2) and serves
// their state (§7.33.1).
//
// Each call runs the opentofu.binary on a copy of the module, made in a
// working directory of its own under <data_dir>/provider-runs that is
// removed afterwards, with no shell between. The request's values reach
// the module only as variables in a JSON variables file, never written
// into its configuration: tidepool_vm, tidepool_template,
// tidepool_provider_options, tidepool_user_data, tidepool_volumes and
// tidepool_power. Create, start and stop are applies with tidepool_power
// on or off, status a refresh, and destroy a destroy; list reports the
// instances of the provider's states. The volume, snapshot, regions and
// sizes modes aren't supported yet.
//
// OpenTofu gets the same environment as a script (internal/providers/
// script): a fixed PATH, LANG, HOME and TMPDIR set to the working
// directory, TIDEPOOL_PROVIDER and TIDEPOOL_PROVIDER_MODE, and the
// provider's env and pass_env; and then, so a provider's variables
// can't change them, its data folder in the working directory, a
// private folder of the call's own in the server's temporary folder for
// the provider plugins' sockets (PLUGIN_UNIX_SOCKET_DIR), a plugin cache in
// <data_dir>/provider-cache/tofu, an empty CLI configuration,
// the state backend's address and the run's credentials (TF_HTTP_*), and
// its state encryption (TF_ENCRYPTION). It runs, and is stopped, as a
// script is.
package tofu

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/script"
	"github.com/josegonzalez/tidepool/internal/store"
)

// Options configures a Runner beyond its declaration.
type Options struct {
	// RunDir is the directory the calls' working directories are made
	// in (storage.data_dir/provider-runs). Required.
	RunDir string
	// SocketTemp is the folder each call's plugin socket folder is made
	// in; os.TempDir() when empty. A Unix socket's path is short, so it
	// isn't under RunDir, whose length is the operator's choice.
	SocketTemp string
	// CacheDir is OpenTofu's plugin cache
	// (storage.data_dir/provider-cache/tofu). Required.
	CacheDir string
	// OpenTofu returns the opentofu settings in effect. Required.
	OpenTofu func() config.OpenTofu
	// Key is the state encryption key (LoadStateKey), or nil.
	Key []byte
	// Backend serves the states. Required.
	Backend *Backend
	// Store holds the states and the resources' records. Required.
	Store *store.Store
	// KillDelay is script.DefaultKillDelay when zero. It is how long
	// OpenTofu has after SIGTERM once the server is stopping; otherwise a
	// cancelled or timed-out call gets opentofu.cancel_grace, so OpenTofu
	// can write the state of what it made.
	KillDelay time.Duration
	// Stopping is closed when the server starts shutting down.
	Stopping <-chan struct{}
	// LookupEnv reads the control server's environment for pass_env;
	// os.LookupEnv when nil.
	LookupEnv func(string) (string, bool)
	Clock     clock.Clock
}

// Runner is an OpenTofu provider.
type Runner struct {
	decl config.Provider
	opts Options
}

// New returns the Runner for a declared OpenTofu provider.
func New(decl config.Provider, o Options) *Runner {
	if o.KillDelay <= 0 {
		o.KillDelay = script.DefaultKillDelay
	}
	if o.LookupEnv == nil {
		o.LookupEnv = os.LookupEnv
	}
	if o.Clock == nil {
		o.Clock = clock.New()
	}
	if o.SocketTemp == "" {
		o.SocketTemp = os.TempDir()
	}
	return &Runner{decl: decl, opts: o}
}

// Factory returns a providers.Factory making Runners with o.
func Factory(o Options) providers.Factory {
	return func(decl config.Provider) (providers.Provider, error) {
		if decl.Type != config.ProviderTypeOpenTofu {
			return nil, fmt.Errorf("providers: provider %s has the type %q, not %s", decl.Name, decl.Type, config.ProviderTypeOpenTofu)
		}
		return New(decl, o), nil
	}
}

func (r *Runner) fail(mode providers.Mode, kind providers.Kind, code int, log string, err error) *providers.Error {
	return &providers.Error{Provider: r.decl.Name, Mode: mode, Kind: kind, ExitCode: code, Stderr: log, Err: err}
}

var (
	errTimeout  = errors.New("timed out")
	errDeadline = errors.New("timed out: the caller's deadline passed")
)

// Call runs the module for req.
func (r *Runner) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	if err := ctx.Err(); err != nil {
		return providers.Response{}, r.fail(req.Mode, providers.KindCancelled, 0, "", err)
	}
	switch req.Mode {
	case providers.ModeCreate, providers.ModeStart, providers.ModeStop, providers.ModeStatus, providers.ModeDestroy:
		if req.Resource == "" || req.ProviderID == "" {
			return providers.Response{}, r.fail(req.Mode, providers.KindStart, 0, "", errors.New("the call names no resource"))
		}
	case providers.ModeList:
		return r.list(ctx, req)
	default:
		return providers.Response{}, r.fail(req.Mode, providers.KindUnsupported, script.ExitUnsupported, "", providers.ErrUnsupported)
	}
	key := req.StateKey()
	rec, err := loadRecord(ctx, r.opts.Store, r.opts.Key, key)
	if err != nil {
		return providers.Response{}, r.fail(req.Mode, providers.KindStart, 0, "", err)
	}
	switch {
	case req.Mode == providers.ModeCreate:
		prev := rec
		rec = &record{Vars: varsFor(req), Labels: orEmpty(req.Labels)}
		if prev != nil {
			rec.InstanceID = prev.InstanceID
		}
	case rec != nil && rec.InstanceID == "" && (req.Mode == providers.ModeStart || req.Mode == providers.ModeStop):
		// Applying a create that never finished would make the
		// instance afresh, which start and stop must never do.
		return providers.Response{}, r.fail(req.Mode, providers.KindStart, 0, "",
			errors.New("the instance's creation didn't finish; destroy it and create it again"))
	case rec != nil:
	case req.Mode == providers.ModeStatus:
		// Nothing was made, or it was destroyed.
		return result(providers.StatusResult{State: providers.StateGone}), nil
	case req.Mode == providers.ModeDestroy:
		// Destroying what is gone succeeds, so a retried terminate does.
		return providers.Response{}, nil
	default:
		return providers.Response{}, r.fail(req.Mode, providers.KindStart, 0, "", errors.New("no instance was created for the resource"))
	}
	switch req.Mode {
	case providers.ModeStart:
		rec.Vars["tidepool_power"] = powerOn
	case providers.ModeStop:
		rec.Vars["tidepool_power"] = powerOff
	}
	return r.run(ctx, req, key, rec)
}

func result(v any) providers.Response {
	b, _ := json.Marshal(v)
	return providers.Response{Result: b}
}

func (r *Runner) list(ctx context.Context, req providers.Request) (providers.Response, error) {
	if req.ProviderID == "" {
		return providers.Response{}, r.fail(req.Mode, providers.KindStart, 0, "", errors.New("the call names no provider"))
	}
	instances, err := listInstances(ctx, r.opts.Store, r.opts.Key, req.ProviderID, req.Labels)
	if err != nil {
		return providers.Response{}, r.fail(req.Mode, providers.KindStart, 0, "", err)
	}
	return result(providers.ListResult{Instances: instances}), nil
}

// call is one call's run: its folders, environment and log.
type call struct {
	r          *Runner
	mode       providers.Mode
	providerID string
	dir        string
	// socketDir is the plugins' socket folder (PLUGIN_UNIX_SOCKET_DIR).
	socketDir string
	module    string
	vars      string
	bin       string
	env       []string
	log       bytes.Buffer
	// grace is how long a stopped step has to finish (Options.KillDelay).
	grace time.Duration
	// redact are the values kept out of the log, each with what replaces
	// it: the module source's credentials and the user-data's lines.
	redact []string
}

// minRedacted is the shortest user-data line kept out of the log; a
// shorter one is markup, not a secret.
const minRedacted = 12

// redactions are the replacements of the call's log: the module source
// shown without its credentials, and each user-data line (a join token
// among them), in case a module shows a value it should mark sensitive.
func redactions(source, userData string) []string {
	var out []string
	if source != "" {
		out = append(out, source, config.RedactModuleSource(source))
	}
	lines := strings.Split(userData, "\n")
	slices.SortFunc(lines, func(a, b string) int { return len(b) - len(a) })
	for _, line := range lines {
		if line = strings.TrimSpace(line); len(line) >= minRedacted {
			out = append(out, line, "***")
		}
	}
	return out
}

// step runs OpenTofu with args in the module copy, adding its output to
// the call's log, and returns its result.
func (c *call) step(ctx context.Context, args ...string) (script.Result, error) {
	return c.stepWith(ctx, nil, args...)
}

// stepWith is step with variables added to OpenTofu's environment.
func (c *call) stepWith(ctx context.Context, extra []string, args ...string) (script.Result, error) {
	argv := append([]string{"-chdir=" + c.module}, args...)
	res, err := script.Exec(ctx, script.Command{Path: c.bin, Args: argv, Dir: c.dir, Env: append(slices.Clone(c.env), extra...),
		KillDelay: c.grace, Hurry: c.r.opts.Stopping, HurryDelay: c.r.opts.KillDelay,
		Clock: c.r.opts.Clock, TailStdout: args[0] != "output", MaxStdout: maxStdout(args[0])})
	if err != nil {
		return res, err
	}
	out := ""
	if args[0] != "output" {
		out = string(res.Stdout)
	}
	chunk := fmt.Sprintf("$ tofu %s\n%s%s", strings.Join(args, " "), out, res.Stderr)
	if len(c.redact) > 0 {
		chunk = strings.NewReplacer(c.redact...).Replace(chunk)
	}
	c.log.WriteString(chunk)
	return res, nil
}

func maxStdout(cmd string) int {
	if cmd == "output" {
		return providers.MaxResponse
	}
	return providers.MaxStderr
}

// logTail is the end of the call's log, as providers.Error.Stderr keeps
// it.
func (c *call) logTail() string {
	b := c.log.Bytes()
	if len(b) <= providers.MaxStderr {
		return string(b)
	}
	return script.TruncatedMarker + string(b[len(b)-providers.MaxStderr:])
}

// run prepares the working directory and runs the module.
func (r *Runner) run(ctx context.Context, req providers.Request, key string, rec *record) (providers.Response, error) {
	o := r.opts.OpenTofu()
	c := &call{r: r, mode: req.Mode, providerID: req.ProviderID, grace: o.CancelGrace.Std(),
		redact: redactions(r.decl.Module.Source, userData(rec))}
	if c.grace <= 0 {
		c.grace = r.opts.KillDelay
	}
	encrypt := o.StateEncryption
	if encrypt && r.opts.Key == nil {
		return providers.Response{}, r.fail(req.Mode, providers.KindStart, 0, "",
			errors.New("state encryption is on, but the server started without a state key; restart it to load one"))
	}
	bin, err := exec.LookPath(o.Binary)
	if err != nil {
		return providers.Response{}, r.fail(req.Mode, providers.KindStart, 0, "", fmt.Errorf("finding opentofu.binary: %w", err))
	}
	c.bin = bin
	defer c.cleanup()
	if err := c.prepare(rec); err != nil {
		return providers.Response{}, r.fail(req.Mode, providers.KindStart, 0, "", err)
	}
	session, end, err := r.opts.Backend.Open(key, encrypt)
	if err != nil {
		return providers.Response{}, r.fail(req.Mode, providers.KindStart, 0, "", err)
	}
	defer end()
	migrate := false
	if encrypt {
		if migrate, err = stateIsPlain(ctx, r.opts.Store, key); err != nil {
			return providers.Response{}, r.fail(req.Mode, providers.KindStart, 0, "", err)
		}
	}
	c.env = r.env(c.dir, c.socketDir, req.Mode, session, EncryptionConfig(r.opts.Key, encrypt, migrate))

	callCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	timer := r.opts.Clock.AfterFunc(r.decl.Timeout().Std(), func() { cancel(errTimeout) })
	defer timer.Stop()

	// What the module did is recorded even when the caller has gone. A
	// create's inputs are recorded before it runs, so whatever a failed
	// apply leaves in the state is destroyed with the same inputs.
	saveCtx := context.WithoutCancel(ctx)
	save := func() error {
		return saveRecord(saveCtx, r.opts.Store, r.opts.Key, key, rec, r.opts.Clock.Now().UTC())
	}
	if req.Mode == providers.ModeCreate {
		if err := save(); err != nil {
			return providers.Response{}, err
		}
	}
	if err := c.steps(callCtx, ctx); err != nil {
		return providers.Response{}, err
	}
	if req.Mode == providers.ModeDestroy {
		if err := deleteResource(saveCtx, r.opts.Store, key); err != nil {
			return providers.Response{}, err
		}
		return providers.Response{}, nil
	}
	if err := save(); err != nil {
		return providers.Response{}, err
	}
	outputs, err := c.outputs(callCtx, ctx)
	if err != nil {
		return providers.Response{}, err
	}
	rec.InstanceID = outputs.InstanceID
	if err := save(); err != nil {
		return providers.Response{}, err
	}
	return r.respond(req.Mode, rec, outputs, c.logTail())
}

// prepare makes the working directory, with the module's copy and the
// variables file, and the plugins' socket folder.
func (c *call) prepare(rec *record) error {
	r := c.r
	if err := os.MkdirAll(r.opts.CacheDir, 0o700); err != nil {
		return fmt.Errorf("making the plugin cache: %w", err)
	}
	dir, err := script.MakeRunDir(r.opts.RunDir)
	if err != nil {
		return err
	}
	c.dir = dir
	// The sockets get a folder of their own (0700) in the temporary
	// folder, whose path is short whatever storage.data_dir is.
	if c.socketDir, err = os.MkdirTemp(r.opts.SocketTemp, "tp"); err != nil {
		return fmt.Errorf("making the plugins' socket folder: %w", err)
	}
	if err := checkSocketDir(c.socketDir, maxSocketPath(runtime.GOOS)); err != nil {
		return err
	}
	c.module = filepath.Join(c.dir, "module")
	if r.decl.Module.Path != "" {
		if err := copyModule(r.decl.Module.Path, c.module, r.decl.Module.Strict); err != nil {
			return fmt.Errorf("copying the module: %w", err)
		}
	} else if err := os.Mkdir(c.module, 0o700); err != nil {
		return err
	}
	c.vars = filepath.Join(c.dir, "tidepool.tfvars.json")
	b, _ := json.Marshal(rec.Vars)
	return os.WriteFile(c.vars, b, 0o600)
}

// socketName is the length of the longest path a provider plugin gives
// its Unix socket in PLUGIN_UNIX_SOCKET_DIR, after the folder: go-plugin
// names it with os.CreateTemp, "/plugin" and up to 10 digits.
const socketName = len("/plugin") + 10

// maxSocketPath is the longest path a Unix socket can have on goos: its
// address holds 104 bytes on macOS and the BSDs and 108 on Linux, and Go
// keeps one for the closing NUL.
func maxSocketPath(goos string) int {
	if goos == "linux" {
		return 107
	}
	return 103
}

// checkSocketDir refuses a call whose plugins' sockets in dir would have
// a path over limit bytes, which OpenTofu would only report as an
// "Unrecognized remote plugin message".
func checkSocketDir(dir string, limit int) error {
	if n := len(dir) + socketName; n > limit {
		return fmt.Errorf("the provider plugins' sockets in %s would have paths of up to %d bytes, over the %d a Unix socket allows; set the server's TMPDIR to a folder at least %d bytes shorter",
			dir, n, limit, n-limit)
	}
	return nil
}

// cleanup removes the call's folders.
func (c *call) cleanup() {
	for _, dir := range []string{c.dir, c.socketDir} {
		if dir != "" {
			_ = os.RemoveAll(dir)
		}
	}
}

// env is OpenTofu's whole environment.
func (r *Runner) env(dir, socketDir string, mode providers.Mode, s Session, encryption string) []string {
	vars := map[string]string{"PATH": script.DefaultPath, "LANG": "C.UTF-8"}
	for _, name := range r.decl.PassEnv {
		if v, ok := r.opts.LookupEnv(name); ok {
			vars[name] = v
		}
	}
	for _, e := range r.decl.Env {
		vars[e.Name] = e.Value.Reveal()
	}
	vars["HOME"], vars["TMPDIR"] = dir, dir
	vars["TIDEPOOL_PROVIDER"], vars["TIDEPOOL_PROVIDER_MODE"] = r.decl.Name, string(mode)
	// Provider plugins make their Unix sockets in the call's socket
	// folder, whose short path checkSocketDir checked.
	vars["PLUGIN_UNIX_SOCKET_DIR"] = socketDir
	vars["TF_DATA_DIR"] = filepath.Join(dir, "data")
	vars["TF_PLUGIN_CACHE_DIR"] = r.opts.CacheDir
	// An empty CLI configuration, so none is read from elsewhere.
	vars["TF_CLI_CONFIG_FILE"] = os.DevNull
	vars["TF_IN_AUTOMATION"], vars["TF_INPUT"] = "1", "0"
	delete(vars, "TF_ENCRYPTION")
	if encryption != "" {
		vars["TF_ENCRYPTION"] = encryption
	}
	for k := range vars {
		if strings.HasPrefix(strings.ToUpper(k), "TF_HTTP_") {
			delete(vars, k)
		}
	}
	for k, v := range s.Env() {
		vars[k] = v
	}
	out := make([]string, 0, len(vars))
	for k, v := range vars {
		out = append(out, k+"="+v)
	}
	return out
}

// steps runs init and the mode's command. A command that finished its
// work as the call was cut short has done it, so the call goes on.
func (c *call) steps(callCtx, ctx context.Context) error {
	flags := []string{"-input=false", "-no-color"}
	store := context.WithoutCancel(ctx)
	// A module fetched from module.source gets no kept lock file: the
	// fetch, into an empty folder, installs its providers by itself.
	lock := &lockFile{shipped: true}
	if c.r.decl.Module.Source == "" {
		var err error
		if lock, err = placeLock(store, c.r.opts.Store, c.providerID, c.module); err != nil {
			return c.r.fail(c.mode, providers.KindStart, 0, "", err)
		}
	}
	if src := c.r.decl.Module.Source; src != "" {
		// The module is fetched into the empty copy first, and the
		// backend added after. The source can hold credentials, so it
		// reaches OpenTofu through its environment, never its
		// arguments, where other users of the host could see it.
		extra := []string{"TF_CLI_ARGS_init=-from-module=" + shellQuote(src)}
		if err := c.checkWith(callCtx, ctx, extra, append([]string{"init", "-backend=false"}, flags...)); err != nil {
			return err
		}
	}
	if err := addBackend(c.module); err != nil {
		return c.r.fail(c.mode, providers.KindStart, 0, c.logTail(), err)
	}
	if err := c.check(callCtx, ctx, append([]string{"init"}, flags...)); err != nil {
		return err
	}
	if err := lock.keep(store, c.r.opts.Store, c.providerID, c.module, c.r.opts.Clock.Now().UTC()); err != nil {
		return c.r.fail(c.mode, providers.KindStart, 0, c.logTail(), err)
	}
	varFile := "-var-file=" + c.vars
	switch c.mode {
	case providers.ModeDestroy:
		return c.check(callCtx, ctx, append([]string{"destroy", "-auto-approve", varFile}, flags...))
	case providers.ModeStatus:
		return c.check(callCtx, ctx, append([]string{"apply", "-refresh-only", "-auto-approve", varFile}, flags...))
	}
	return c.check(callCtx, ctx, append([]string{"apply", "-auto-approve", varFile}, flags...))
}

// shellQuote quotes s as one word for OpenTofu's TF_CLI_ARGS splitting,
// which follows the shell's quoting.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// check runs a step and turns its failure into a *providers.Error.
func (c *call) check(callCtx, ctx context.Context, args []string) error {
	return c.checkWith(callCtx, ctx, nil, args)
}

func (c *call) checkWith(callCtx, ctx context.Context, extra, args []string) error {
	res, err := c.stepWith(callCtx, extra, args...)
	if err != nil {
		return c.r.fail(c.mode, providers.KindStart, 0, c.logTail(), err)
	}
	if res.Code == 0 {
		return nil
	}
	return c.r.failed(c.mode, callCtx, ctx, res.Code, c.logTail())
}

// failed is the error of a step that exited with code.
func (r *Runner) failed(mode providers.Mode, callCtx, ctx context.Context, code int, log string) error {
	switch {
	case errors.Is(context.Cause(callCtx), errTimeout):
		return r.fail(mode, providers.KindTimeout, code, log, errTimeout)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return r.fail(mode, providers.KindTimeout, code, log, errDeadline)
	case callCtx.Err() != nil:
		return r.fail(mode, providers.KindCancelled, code, log, ctx.Err())
	}
	return r.fail(mode, providers.KindExit, code, log, fmt.Errorf("exited with status %d", code))
}

// outputs are the module's outputs the contract names (§7.3.2).
type outputs struct {
	InstanceID   string
	Addresses    providers.Addresses
	CostEstimate *providers.CostEstimate
}

// outputs reads the module's outputs. They are read even when the call
// was cut short once the module had done its work: reading them is
// quick, and is given the kill delay.
func (c *call) outputs(callCtx, ctx context.Context) (outputs, error) {
	readCtx := callCtx
	if callCtx.Err() != nil {
		var cancel context.CancelFunc
		readCtx, cancel = context.WithCancel(context.WithoutCancel(ctx))
		defer cancel()
		t := c.r.opts.Clock.AfterFunc(c.r.opts.KillDelay, cancel)
		defer t.Stop()
	}
	res, err := c.step(readCtx, "output", "-json", "-no-color")
	if err != nil {
		return outputs{}, c.r.fail(c.mode, providers.KindStart, 0, c.logTail(), err)
	}
	if res.Code != 0 {
		return outputs{}, c.r.failed(c.mode, readCtx, ctx, res.Code, c.logTail())
	}
	o, err := parseOutputs(res.Stdout, res.StdoutOver)
	if err != nil {
		return o, c.r.fail(c.mode, providers.KindResponse, 0, c.logTail(), err)
	}
	return o, nil
}

// parseOutputs reads tofu output -json.
func parseOutputs(out []byte, over bool) (outputs, error) {
	var o outputs
	if over {
		return o, fmt.Errorf("the module's outputs are over %d bytes", providers.MaxResponse)
	}
	var raw map[string]struct {
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(out, &raw); err != nil {
		return o, fmt.Errorf("the module's outputs aren't JSON: %w", err)
	}
	if v, ok := raw["instance_id"]; ok && string(v.Value) != "null" {
		if err := json.Unmarshal(v.Value, &o.InstanceID); err != nil {
			return o, errors.New("the module's instance_id output must be a string")
		}
	}
	if v, ok := raw["addresses"]; ok && string(v.Value) != "null" {
		dec := json.NewDecoder(bytes.NewReader(v.Value))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&o.Addresses); err != nil {
			return o, fmt.Errorf("the module's addresses output must have public and private lists: %w", err)
		}
	}
	if v, ok := raw["cost_estimate"]; ok && string(v.Value) != "null" {
		dec := json.NewDecoder(bytes.NewReader(v.Value))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&o.CostEstimate); err != nil {
			return o, fmt.Errorf("the module's cost_estimate output is invalid: %w", err)
		}
	}
	return o, nil
}

// respond is the call's response from the module's outputs.
func (r *Runner) respond(mode providers.Mode, rec *record, o outputs, log string) (providers.Response, error) {
	var resp providers.Response
	switch mode {
	case providers.ModeCreate:
		if o.InstanceID == "" {
			return resp, r.fail(mode, providers.KindResponse, 0, log, errors.New("the module has no instance_id output"))
		}
		resp = result(providers.CreateResult{InstanceID: o.InstanceID, Addresses: o.Addresses})
	case providers.ModeStatus:
		st := providers.StatusResult{State: providers.StateGone}
		if o.InstanceID != "" {
			st = providers.StatusResult{State: providers.StateRunning, Addresses: o.Addresses}
			if rec.power() == powerOff {
				st.State = providers.StateStopped
			}
		}
		resp = result(st)
	}
	resp.CostEstimate = o.CostEstimate
	return resp, nil
}
