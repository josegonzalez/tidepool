package devcontainer

import (
	"errors"
	"io/fs"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// trustAll trusts every file, as tests don't run as root.
func trustAll(os.FileInfo) bool { return true }

var testID = strings.Repeat("0f", 32)

func good() Record {
	return Record{UID: 1000, Container: testID, RemoteUser: "vscode", Workspace: "/workspaces/api", Env: []string{"A=1", "B="}}
}

func TestValidate(t *testing.T) {
	t.Parallel()
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	withLocal := good()
	withLocal.LocalFolder = "/home/ada/repo"
	if err := withLocal.Validate(); err != nil {
		t.Error(err)
	}
	if err := (Record{UID: 1, Error: "its build failed", LocalFolder: "/home/ada/repo"}).Validate(); err != nil {
		t.Error(err)
	}
	bad := map[string]func(*Record){
		"negative uid":     func(r *Record) { r.UID = -1 },
		"short id":         func(r *Record) { r.Container = "abc" },
		"upper id":         func(r *Record) { r.Container = strings.ToUpper(testID) },
		"id with a dash":   func(r *Record) { r.Container = "-" + testID[1:] },
		"user with colon":  func(r *Record) { r.RemoteUser = "a:b" },
		"user with line":   func(r *Record) { r.RemoteUser = "a\nb" },
		"user with dash":   func(r *Record) { r.RemoteUser = "-u" },
		"no user":          func(r *Record) { r.RemoteUser = "" },
		"relative folder":  func(r *Record) { r.Workspace = "work" },
		"folder with line": func(r *Record) { r.Workspace = "/w\n/x" },
		"long folder":      func(r *Record) { r.Workspace = "/" + strings.Repeat("a", 4096) },
		"bad name":         func(r *Record) { r.Env = []string{"1A=x"} },
		"no equals":        func(r *Record) { r.Env = []string{"A"} },
		"nul value":        func(r *Record) { r.Env = []string{"A=\x00"} },
		"line in value":    func(r *Record) { r.Env = []string{"A=a\nb"} },
		"huge value":       func(r *Record) { r.Env = []string{"A=" + strings.Repeat("x", 33<<10)} },
		"relative local":   func(r *Record) { r.LocalFolder = "repo" },
		"local with line":  func(r *Record) { r.LocalFolder = "/r\n" },
		"error, bad local": func(r *Record) { *r = Record{UID: 1, Error: "x", LocalFolder: "r"} },
		"too many":         func(r *Record) { r.Env = slices.Repeat([]string{"A=1"}, MaxEnv+1) },
		"error and id":     func(r *Record) { r.Error = "x" },
		"long error": func(r *Record) {
			*r = Record{Error: strings.Repeat("x", maxError+1)}
		},
		"nul error": func(r *Record) { *r = Record{Error: "a\x00"} },
	}
	for name, change := range bad {
		r := good()
		change(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("%s passed", name)
		}
		if _, err := Marshal(r); err == nil {
			t.Errorf("%s was marshalled", name)
		}
	}
	if got := cut(strings.Repeat("a", 70)); len(got) != 67 {
		t.Errorf("cut = %q", got)
	}
}

func TestReadAndMarshal(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	rec := good()
	b, err := Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Read(dir, 1000, trustAll); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing = %v", err)
	}
	_ = os.WriteFile(File(dir, 1000), b, 0o644)
	got, err := Read(dir, 1000, trustAll)
	if err != nil || !slices.Equal(got.Env, rec.Env) || got.Container != rec.Container {
		t.Fatalf("read = %+v, %v", got, err)
	}
	// Files that aren't root's aren't read: tests aren't root, so the
	// default refuses this one.
	if os.Geteuid() != 0 {
		if _, err := Read(dir, 1000, nil); !errors.Is(err, ErrUntrusted) {
			t.Errorf("untrusted = %v", err)
		}
	}
	// A trusted file in a folder that isn't.
	trustFile := func(info os.FileInfo) bool { return !info.IsDir() }
	if _, err := Read(dir, 1000, trustFile); !errors.Is(err, ErrUntrusted) {
		t.Errorf("untrusted folder = %v", err)
	}
	// Another account's record, one that isn't JSON, one with fields it
	// doesn't know, one that isn't valid, and one too large.
	for name, content := range map[string]string{
		"another's": `{"uid":1001,"error":"x"}`,
		"not json":  "nope",
		"unknown":   `{"uid":1000,"error":"x","more":1}`,
		"invalid":   `{"uid":1000,"container":"x"}`,
		"too large": `{"uid":1000,"error":"` + strings.Repeat("x", MaxFile) + `"}`,
	} {
		_ = os.WriteFile(File(dir, 1000), []byte(content), 0o644)
		if _, err := Read(dir, 1000, trustAll); err == nil {
			t.Errorf("%s was read", name)
		}
	}
	// A folder in the file's place.
	_ = os.Remove(File(dir, 1000))
	_ = os.Mkdir(File(dir, 1000), 0o755)
	if _, err := Read(dir, 1000, trustAll); err == nil {
		t.Error("a folder was read")
	}
	// A record too large to write.
	huge := good()
	huge.Env = nil
	for i := range MaxEnv {
		huge.Env = append(huge.Env, "V"+strings.Repeat("x", 3)+string(rune('a'+i%26))+"="+strings.Repeat("y", 2000))
	}
	if _, err := Marshal(huge); err == nil {
		t.Error("a huge record was marshalled")
	}
	if !strings.HasSuffix(File("/d", 7), "/d/7") {
		t.Error(File("/d", 7))
	}
}

func TestRootOnly(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	info, _ := os.Stat(dir)
	if RootOnly(info) != (os.Geteuid() == 0) {
		t.Errorf("RootOnly = %v", RootOnly(info))
	}
}

func TestParseUp(t *testing.T) {
	t.Parallel()
	out := "[1 ms] log {\n" + `{"outcome":"success","containerId":"abc","remoteUser":"node","remoteWorkspaceFolder":"/w"}` + "\n\n"
	u, ok := ParseUp(out)
	if !ok || u.ContainerID != "abc" || u.RemoteUser != "node" || u.RemoteWorkspaceFolder != "/w" {
		t.Errorf("up = %+v, %v", u, ok)
	}
	for _, out := range []string{"", "no json", `{"other":1}`} {
		if _, ok := ParseUp(out); ok {
			t.Errorf("%q parsed", out)
		}
	}
}

func TestReadConfiguration(t *testing.T) {
	t.Parallel()
	c, err := ReadConfiguration([]byte("log\n" + `{"configuration":{"remoteUser":"old"},"workspace":{"workspaceFolder":"/w"},` +
		`"mergedConfiguration":{"remoteUser":"node","containerUser":"root","remoteEnv":{"A":"1","B":null}}}`))
	if err != nil || len(c.RemoteEnv) != 1 || c.RemoteEnv["A"] != "1" || c.RemoteUser != "node" || c.Workspace != "/w" {
		t.Errorf("merged = %+v, %v", c, err)
	}
	c, err = ReadConfiguration([]byte(`{"configuration":{"containerUser":"app","remoteEnv":{"C":"3"}}}`))
	if err != nil || c.RemoteEnv["C"] != "3" || c.RemoteUser != "app" || c.Workspace != "" {
		t.Errorf("configuration = %+v, %v", c, err)
	}
	if _, err := ReadConfiguration([]byte("not json")); err == nil {
		t.Error("not json was read")
	}
}

// TestResolveStaysSmall: references that would expand to gigabytes are
// left out without being expanded, and so is what comes after the most
// variables a record holds.
func TestResolveStaysSmall(t *testing.T) {
	big := []string{"BIG=" + strings.Repeat("x", 100<<10), "HALF=" + strings.Repeat("y", maxEnvValue/2)}
	refs := strings.Repeat("${containerEnv:BIG}", 5000)
	halves := map[string]string{"A": refs, "B": "${containerEnv:HALF}${containerEnv:HALF}", "C": "${containerEnv:HALF}${containerEnv:HALF}z"}
	for i := range 4 * MaxEnv {
		halves["V"+strconv.Itoa(i)] = "${containerEnv:HALF}"
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	env, skipped := Resolve(halves, big)
	runtime.ReadMemStats(&after)
	if len(env) != MaxEnv || len(env[0]) != len("B=")+maxEnvValue || !slices.Equal(skipped, []string{"A", "C", "and every variable after the first 256"}) {
		t.Errorf("resolved %d, %q", len(env), skipped)
	}
	if used := after.TotalAlloc - before.TotalAlloc; used > 64<<20 {
		t.Errorf("resolving took %d MiB", used>>20)
	}
}

func TestResolve(t *testing.T) {
	t.Parallel()
	env, skipped := Resolve(map[string]string{
		"PATH":  "${containerEnv:PATH}:/x",
		"DEF":   "${containerEnv:NONE:fallback}",
		"EMPTY": "${containerEnv:NONE}",
		"LOCAL": "${localEnv:HOME}",
		"1BAD":  "x",
		"NUL":   "a\x00",
		"LINES": "a\nb",
	}, []string{"PATH=/bin", "junk"})
	if !slices.Equal(env, []string{"DEF=fallback", "EMPTY=", "PATH=/bin:/x"}) || !slices.Equal(skipped, []string{"1BAD", "LINES", "LOCAL", "NUL"}) {
		t.Errorf("resolve = %q, %q", env, skipped)
	}
	many := map[string]string{}
	for i := range MaxEnv + 2 {
		many["V"+strings.Repeat("a", i%5)+string(rune('A'+i%26))+strings.Repeat("b", i/26)] = "x"
	}
	env, skipped = Resolve(many, nil)
	if len(env) != MaxEnv || len(skipped) != 1 {
		t.Errorf("many = %d, %q", len(env), skipped)
	}
}
