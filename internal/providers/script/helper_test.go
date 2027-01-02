package script

// The test binary is also the fake provider script: run with
// FAKE_PROVIDER set, TestMain acts as a script instead of running the
// tests. FAKE_PROVIDER picks the behavior:
//
//	cloud        an instance lifecycle kept in files under FAKE_DIR,
//	             with the state blob {"instance_id": id}
//	echo         answers its request, arguments, environment and working
//	             directory as the result
//	exit         writes FAKE_STDERR to stderr and FAKE_STDOUT to stdout,
//	             after the most it may write in spaces if FAKE_FLOOD is set,
//	             and exits FAKE_EXIT
//	big-stdout   writes more than MaxResponse bytes
//	big-stderr   writes more than MaxStderr bytes ending in "THE END"
//	hang         connects to FAKE_READY, then waits to be killed
//	ignore-term  ignores SIGTERM, connects to FAKE_READY, then waits
//	finish-on-term  connects to FAKE_READY, waits for SIGTERM, then
//	             answers with the state {"done": true} (or, with
//	             FAKE_BAD_OUTPUT, output that isn't a response) and exits 0
//	orphan       starts a child holding stdout (in its own session with
//	             FAKE_SETSID), writes its pid to FAKE_DIR/child, then
//	             answers and exits
//	no-read      answers without reading stdin

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/providers"
)

func TestMain(m *testing.M) {
	if b := os.Getenv("FAKE_PROVIDER"); b != "" {
		// A coverage build writes its data as it exits, to GOCOVERDIR,
		// and warns on stderr without one. The script writes to a
		// directory of its own, its call's TMPDIR, rather than the
		// test's: scripts exiting together there can name their
		// temporary meta-data file after the same clock reading (macOS
		// reads it to the microsecond), and the one whose rename fails
		// says so on stderr (#112). What it would measure is test code.
		_ = os.Setenv("GOCOVERDIR", os.TempDir())
		os.Exit(fakeScript(b))
	}
	os.Exit(m.Run())
}

func answer(v any, state any) int {
	out := map[string]any{"result": v}
	if state != nil {
		out["state"] = state
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
	return 0
}

// signalReady tells the test the script is ready, when it is waiting.
func signalReady() {
	if c, err := net.Dial("unix", os.Getenv("FAKE_READY")); err == nil {
		_ = c.Close()
	}
}

// waitForKill blocks until the process is killed. It sleeps, rather than
// blocking forever, which the runtime would call a deadlock and exit;
// this runs in the fake script, never in a test.
func waitForKill() {
	for {
		time.Sleep(time.Hour)
	}
}

func fakeScript(behavior string) int {
	switch behavior {
	case "exit":
		_, _ = os.Stderr.WriteString(os.Getenv("FAKE_STDERR"))
		if os.Getenv("FAKE_FLOOD") != "" {
			_, _ = os.Stdout.WriteString(strings.Repeat(" ", providers.MaxResponse))
		}
		_, _ = os.Stdout.WriteString(os.Getenv("FAKE_STDOUT"))
		code, _ := strconv.Atoi(os.Getenv("FAKE_EXIT"))
		return code
	case "big-stdout":
		_, _ = io.Copy(io.Discard, os.Stdin)
		_, _ = os.Stdout.WriteString(`{"result":"` + strings.Repeat("x", providers.MaxResponse) + `"}`)
		return 0
	case "big-stderr":
		_, _ = os.Stderr.WriteString(strings.Repeat("y", providers.MaxStderr*2) + "THE END")
		return 1
	case "hang":
		signalReady()
		waitForKill()
	case "ignore-term":
		signal.Ignore(syscall.SIGTERM)
		signalReady()
		waitForKill()
	case "finish-on-term":
		term := make(chan os.Signal, 1)
		signal.Notify(term, syscall.SIGTERM)
		signalReady()
		<-term
		if os.Getenv("FAKE_BAD_OUTPUT") != "" {
			_, _ = os.Stdout.WriteString("not a response")
			return 0
		}
		return answer(providers.RegionsResult{Regions: []string{"late"}}, map[string]bool{"done": true})
	case "orphan":
		self, _ := os.Executable()
		child := exec.Command(self)
		child.Env = []string{"FAKE_PROVIDER=hang"}
		child.Stdout = os.Stdout
		if os.Getenv("FAKE_SETSID") != "" {
			child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		}
		if err := child.Start(); err != nil {
			return 2
		}
		_ = os.WriteFile(filepath.Join(os.Getenv("FAKE_DIR"), "child"), []byte(strconv.Itoa(child.Process.Pid)), 0o600)
		return answer(providers.RegionsResult{Regions: []string{"a"}}, nil)
	case "no-read":
		return answer(providers.RegionsResult{Regions: []string{"a"}}, nil)
	}
	var req providers.Request
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		fmt.Fprintln(os.Stderr, "bad request:", err)
		return 2
	}
	switch behavior {
	case "echo":
		wd, _ := os.Getwd()
		env := os.Environ()
		slices.Sort(env)
		return answer(map[string]any{"request": req, "args": os.Args[1:], "env": env, "cwd": wd}, nil)
	case "cloud":
		return fakeCloud(req)
	}
	fmt.Fprintln(os.Stderr, "unknown behavior", behavior)
	return 2
}

type cloudInstance struct {
	State  string            `json:"state"`
	Labels map[string]string `json:"labels"`
}

func fakeCloud(req providers.Request) int {
	dir := os.Getenv("FAKE_DIR")
	path := func(id string) string { return filepath.Join(dir, "i-"+id+".json") }
	if os.Args[1] != string(req.Mode) {
		fmt.Fprintln(os.Stderr, "the argument isn't the mode")
		return 2
	}
	load := func(id string) (*cloudInstance, bool) {
		b, err := os.ReadFile(path(id))
		if err != nil {
			return nil, false
		}
		var in cloudInstance
		_ = json.Unmarshal(b, &in)
		return &in, true
	}
	save := func(id string, in *cloudInstance) {
		b, _ := json.Marshal(in)
		_ = os.WriteFile(path(id), b, 0o600)
	}
	var st struct {
		InstanceID string `json:"instance_id"`
	}
	_ = json.Unmarshal(req.State, &st)
	switch req.Mode {
	case providers.ModeCreate:
		entries, _ := os.ReadDir(dir)
		id := strconv.Itoa(len(entries) + 1)
		save(id, &cloudInstance{State: providers.StateRunning, Labels: req.Labels})
		return answer(providers.CreateResult{InstanceID: id}, map[string]string{"instance_id": id})
	case providers.ModeList:
		entries, _ := os.ReadDir(dir)
		out := providers.ListResult{Instances: []providers.Instance{}}
		for _, e := range entries {
			id := strings.TrimSuffix(strings.TrimPrefix(e.Name(), "i-"), ".json")
			in, _ := load(id)
			if maps.EqualFunc(in.Labels, req.Labels, func(a, b string) bool { return a == b }) {
				out.Instances = append(out.Instances, providers.Instance{InstanceID: id, State: in.State, Labels: in.Labels})
			}
		}
		return answer(out, nil)
	case providers.ModeRegions:
		return answer(providers.RegionsResult{Regions: []string{"local"}}, nil)
	case providers.ModeStart, providers.ModeStop, providers.ModeStatus, providers.ModeDestroy:
	default:
		return ExitUnsupported
	}
	in, ok := load(req.InstanceID)
	if ok && st.InstanceID != req.InstanceID {
		fmt.Fprintln(os.Stderr, "the state doesn't name the instance")
		return 1
	}
	switch {
	case req.Mode == providers.ModeStatus && !ok:
		return answer(providers.StatusResult{State: providers.StateGone}, nil)
	case req.Mode == providers.ModeDestroy:
		_ = os.Remove(path(req.InstanceID))
		return answer(struct{}{}, json.RawMessage("null"))
	case !ok:
		fmt.Fprintln(os.Stderr, "no such instance")
		return 1
	case req.Mode == providers.ModeStatus:
		return answer(providers.StatusResult{State: in.State}, nil)
	case req.Mode == providers.ModeStart:
		in.State = providers.StateRunning
	default:
		in.State = providers.StateStopped
	}
	save(req.InstanceID, in)
	return answer(struct{}{}, nil)
}
