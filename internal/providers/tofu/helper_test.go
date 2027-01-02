package tofu

// The test binary is also a fake tofu: run with FAKE_TOFU set, TestMain
// acts as OpenTofu instead of running the tests, so the runner's logic is
// tested without OpenTofu. Every run appends its arguments, environment
// and variables file to FAKE_DIR/calls. FAKE_TOFU picks the behavior:
//
//	ok              every command succeeds; output prints FAKE_OUTPUTS
//	                or outputs naming instance i-1
//	                (a fetch of a module.source copies FAKE_FETCHED, if set)
//	fail            apply and destroy write "boom" to stderr and exit 1
//	fail-plan       plan exits 1
//	killed          apply is killed by a signal
//	fail-store      apply leaves a state it couldn't store and exits 1
//	big-log         apply writes more than MaxStderr bytes ending in
//	                "THE END" to stderr and exits 1
//	fail-init       init exits 1
//	hang-init       init connects to FAKE_READY, then waits to be killed, or
//	                for the connection to be closed
//	fail-output     output exits 1
//	big-output      output writes more than MaxResponse bytes
//	hang            apply connects to FAKE_READY, then waits to be killed
//	finish-on-term  apply connects to FAKE_READY, waits for SIGTERM, then
//	                exits 0
//
// With FAKE_STATE set, apply first stores a state, unless FAKE_UNSTORED is
// set, and state pull prints FAKE_STATE, or fails when it is "-".
//
// Run with FAKE_PLUGIN set instead, it is a provider plugin (fakePlugin).

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/providers"
)

func TestMain(m *testing.M) {
	if b := os.Getenv("FAKE_TOFU"); b != "" {
		// Coverage goes to the call's TMPDIR, not the test's GOCOVERDIR,
		// as the script package's fake does (#112): fakes exiting
		// together there can collide on a temporary file and write the
		// error to stderr.
		_ = os.Setenv("GOCOVERDIR", os.TempDir())
		os.Exit(fakeTofu(b))
	}
	if record := os.Getenv("FAKE_PLUGIN"); record != "" {
		_ = os.Setenv("GOCOVERDIR", os.TempDir())
		os.Exit(fakePlugin(record))
	}
	os.Exit(m.Run())
}

// fakePlugin is a provider plugin that makes its Unix socket as
// go-plugin's server does, in PLUGIN_UNIX_SOCKET_DIR or else the
// temporary folder, then writes the socket's path and the error
// listening on it, if any, to record, and exits 1.
func fakePlugin(record string) int {
	f, err := os.CreateTemp(os.Getenv("PLUGIN_UNIX_SOCKET_DIR"), "plugin")
	if err != nil {
		_ = os.WriteFile(record, []byte("\n"+err.Error()), 0o600)
		return 1
	}
	path := f.Name()
	_ = f.Close()
	_ = os.Remove(path)
	msg := ""
	if l, err := net.Listen("unix", path); err != nil {
		msg = err.Error()
	} else {
		_ = l.Close()
	}
	_ = os.WriteFile(record, []byte(path+"\n"+msg), 0o600)
	return 1
}

// fakeCall is one recorded run of the fake.
type fakeCall struct {
	Args []string       `json:"args"`
	Env  []string       `json:"env"`
	Vars map[string]any `json:"vars"`
	Dir  string         `json:"dir"`
	// Files are the module copy's files.
	Files []string `json:"files"`
}

func recordCall(args []string) {
	c := fakeCall{Args: args, Env: os.Environ()}
	slices.Sort(c.Env)
	c.Dir, _ = os.Getwd()
	for _, a := range args {
		if p, ok := strings.CutPrefix(a, "-var-file="); ok {
			b, _ := os.ReadFile(p)
			_ = json.Unmarshal(b, &c.Vars)
		}
		if p, ok := strings.CutPrefix(a, "-chdir="); ok {
			_ = filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
				if err == nil && !d.IsDir() {
					rel, _ := filepath.Rel(p, path)
					c.Files = append(c.Files, rel)
				}
				return nil
			})
		}
	}
	b, _ := json.Marshal(c)
	f, err := os.OpenFile(filepath.Join(os.Getenv("FAKE_DIR"), "calls"), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Close()
}

// sendState stores a state in the backend, as an apply does.
func sendState() {
	rq, _ := http.NewRequest(http.MethodPost, os.Getenv("TF_HTTP_ADDRESS"), strings.NewReader(`{"encrypted_data":"x"}`))
	rq.SetBasicAuth(os.Getenv("TF_HTTP_USERNAME"), os.Getenv("TF_HTTP_PASSWORD"))
	if resp, err := http.DefaultClient.Do(rq); err == nil {
		_ = resp.Body.Close()
	}
}

func signalReady() {
	if c, err := net.Dial("unix", os.Getenv("FAKE_READY")); err == nil {
		_ = c.Close()
	}
}

// waitForKill blocks until the process is killed; this runs in the fake,
// never in a test.
func waitForKill() {
	for {
		time.Sleep(time.Hour)
	}
}

const defaultOutputs = `{"instance_id":{"sensitive":false,"type":"string","value":"i-1"},` +
	`"addresses":{"value":{"public":["192.0.2.1"],"private":[]}},"volume_ids":{"value":[]}}`

func fakeTofu(behavior string) int {
	args := os.Args[1:]
	recordCall(args)
	if len(args) < 2 {
		return 2
	}
	cmd := args[1]
	switch {
	case cmd == "init" && behavior == "fail-init":
		// OpenTofu names the source it copies, which can hold
		// credentials.
		fmt.Fprintf(os.Stderr, "init failed: %s\n", os.Getenv("TF_CLI_ARGS_init"))
		return 1
	case cmd == "init" && behavior == "hang-init":
		if c, err := net.Dial("unix", os.Getenv("FAKE_READY")); err == nil {
			_, _ = io.Copy(io.Discard, c)
		}
		return 1
	case cmd == "output" && behavior == "fail-output":
		return 1
	case cmd == "output" && behavior == "big-output":
		_, _ = os.Stdout.WriteString(`{"x":{"value":"` + strings.Repeat("x", providers.MaxResponse) + `"}}`)
		return 0
	case cmd == "output":
		out := os.Getenv("FAKE_OUTPUTS")
		if out == "" {
			out = defaultOutputs
		}
		_, _ = os.Stdout.WriteString(out)
		return 0
	case cmd == "plan":
		if behavior == "fail-plan" {
			return 1
		}
		return 0
	case cmd == "state":
		if os.Getenv("FAKE_STATE") == "-" {
			return 1
		}
		_, _ = os.Stdout.WriteString(os.Getenv("FAKE_STATE"))
		return 0
	case cmd == "init" && os.Getenv("TF_CLI_ARGS_init") != "" && os.Getenv("FAKE_FETCHED") != "":
		// The fetch of a module.source.
		if err := os.CopyFS(strings.TrimPrefix(args[0], "-chdir="), os.DirFS(os.Getenv("FAKE_FETCHED"))); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	case cmd == "init":
		fmt.Println("Initializing the backend...")
		return 0
	}
	if os.Getenv("FAKE_STATE") != "" && os.Getenv("FAKE_UNSTORED") == "" {
		sendState()
	}
	switch behavior {
	case "fail-store":
		_ = os.WriteFile(filepath.Join(strings.TrimPrefix(args[0], "-chdir="), errored), []byte("{}"), 0o600)
		return 1
	case "killed":
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		waitForKill()
	case "big-log":
		_, _ = os.Stderr.WriteString(strings.Repeat("y", providers.MaxStderr*2) + "THE END")
		return 1
	case "fail":
		// A module that shows its user data, which holds a join token.
		for _, a := range args {
			if p, ok := strings.CutPrefix(a, "-var-file="); ok {
				var vars map[string]any
				b, _ := os.ReadFile(p)
				_ = json.Unmarshal(b, &vars)
				fmt.Fprintf(os.Stderr, "user_data = %v\n", vars["tidepool_user_data"])
			}
		}
		fmt.Fprintln(os.Stderr, "boom")
		return 1
	case "ignore-term":
		signal.Ignore(syscall.SIGTERM)
		signalReady()
		waitForKill()
	case "hang":
		signalReady()
		waitForKill()
	case "finish-on-term":
		term := make(chan os.Signal, 1)
		signal.Notify(term, syscall.SIGTERM)
		signalReady()
		<-term
		return 0
	}
	fmt.Println("Apply complete!")
	return 0
}
