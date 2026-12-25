package commands

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// sshConfigAPI serves what ssh-config reads: the caller (vera), the
// gateway at port and vera's servers, two pages of them.
func sshConfigAPI(t *testing.T, host string, port int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	write := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/me", func(w http.ResponseWriter, _ *http.Request) {
		write(w, gen.User{Id: "u1", Username: "vera"})
	})
	mux.HandleFunc("GET /api/gateway", func(w http.ResponseWriter, _ *http.Request) {
		write(w, gen.Gateway{Host: host, Port: port})
	})
	mux.HandleFunc("GET /api/vms", func(w http.ResponseWriter, r *http.Request) {
		// The servers shared with vera: one to connect to, on the second
		// page, and one only to look at.
		if r.URL.Query().Get("shared") == "true" {
			connect, view := []gen.ServerAction{gen.ServerActionConnect}, []gen.ServerAction{gen.ServerActionViewSessions}
			if r.URL.Query().Get("cursor") == "" {
				next := "2"
				write(w, gen.VMPage{Items: []gen.VM{{Id: "d", Name: "dim-dove", Owner: "olga", Access: &view}}, NextCursor: &next})
				return
			}
			write(w, gen.VMPage{Items: []gen.VM{{Id: "c", Name: "calm-crane", Owner: "olga", Access: &connect}}})
			return
		}
		if r.URL.Query().Get("owner") != "vera" {
			http.Error(w, `{"error":{"code":"bad_request","message":"owner"}}`, http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("cursor") == "" {
			next := "2"
			write(w, gen.VMPage{Items: []gen.VM{{Id: "a", Name: "quiet-heron", Owner: "vera"}}, NextCursor: &next})
			return
		}
		write(w, gen.VMPage{Items: []gen.VM{{Id: "b", Name: "brave-otter", Owner: "vera"}}})
	})
	hs := httptest.NewServer(mux)
	t.Cleanup(hs.Close)
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("token"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TIDEPOOL_SERVER", hs.URL)
	t.Setenv("TIDEPOOL_TOKEN_FILE", file)
	return hs
}

// TestSSHConfig sets the environment and swaps stdout, so it isn't
// parallel.
func TestSSHConfig(t *testing.T) {
	sshConfigAPI(t, "tidepool.example.com", 2222)
	want := "# Tidepool servers of vera, through the gateway at tidepool.example.com port 2222. Written by `tidepool ssh-config`.\n" +
		"\nHost brave-otter\n  HostName brave-otter\n  Port 22\n  User vera\n  ProxyJump vera@tidepool.example.com:2222\n" +
		"  HostKeyAlias [tidepool.example.com]:2222\n" +
		"\nHost olga+calm-crane\n  HostName olga+calm-crane\n  Port 22\n  User vera\n  ProxyJump vera@tidepool.example.com:2222\n" +
		"  HostKeyAlias [tidepool.example.com]:2222\n" +
		"\nHost quiet-heron\n  HostName quiet-heron\n  Port 22\n  User vera\n  ProxyJump vera@tidepool.example.com:2222\n" +
		"  HostKeyAlias [tidepool.example.com]:2222\n"
	if out := ok(t, "ssh-config"); out != want {
		t.Errorf("ssh-config = %q", out)
	}
	if out := ok(t, "ssh-config", "--json"); !strings.Contains(out, `"host_key_alias": "[tidepool.example.com]:2222"`) ||
		!strings.Contains(out, `"proxy_jump": "vera@tidepool.example.com:2222"`) || !strings.Contains(out, `"port": 22`) {
		t.Errorf("ssh-config --json = %q", out)
	}

	// --write replaces the file, under the home directory for "~/".
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".ssh", "tidepool.config")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := ok(t, "ssh-config", "--write"); !strings.Contains(out, "Wrote 3 Host entries to "+path) || !strings.Contains(out, "Include "+path) {
		t.Errorf("ssh-config --write = %q", out)
	}
	if b, _ := os.ReadFile(path); string(b) != want {
		t.Errorf("wrote %q", b)
	}
	other := filepath.Join(t.TempDir(), "conf.d", "tidepool")
	ok(t, "ssh-config", "--write", "--file", other)
	if b, _ := os.ReadFile(other); string(b) != want {
		t.Errorf("wrote %q", b)
	}
	// --write --json writes the file, then prints the entries.
	asJSON := filepath.Join(t.TempDir(), "json")
	if out := ok(t, "ssh-config", "--write", "--json", "--file", asJSON); !strings.Contains(out, `"host": "brave-otter"`) {
		t.Errorf("ssh-config --write --json = %q", out)
	}
	if b, _ := os.ReadFile(asJSON); string(b) != want {
		t.Errorf("wrote %q", b)
	}
	// A file that can't be written.
	blocker := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(blocker, nil, 0o600)
	if out := fail(t, "ssh-config", "--write", "--file", filepath.Join(blocker, "sub", "x")); !strings.Contains(out, "writing") {
		t.Errorf("an unwritable file = %q", out)
	}
	if out := fail(t, "ssh-config", "--write", "--file", blocker+"/"); !strings.Contains(out, "writing") {
		t.Errorf("a file that is a folder = %q", out)
	}
}

func TestSSHConfigFailures(t *testing.T) {
	// The API refusing each read fails the command.
	for _, path := range []string{"/api/me", "/api/gateway", "/api/vms", "/api/vms?shared"} {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /api/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			at := r.URL.Path
			if r.URL.Query().Get("shared") != "" {
				at += "?shared"
			}
			switch at {
			case "/api/vms":
				if path != at {
					_ = json.NewEncoder(w).Encode(gen.VMPage{Items: []gen.VM{}})
					return
				}
				fallthrough
			case path:
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":{"code":"forbidden","message":"no"}}`))
			case "/api/me":
				_ = json.NewEncoder(w).Encode(gen.User{Username: "vera"})
			case "/api/gateway":
				_ = json.NewEncoder(w).Encode(gen.Gateway{Host: "h", Port: 22})
			}
		})
		hs := httptest.NewServer(mux)
		file := filepath.Join(t.TempDir(), "token")
		_ = os.WriteFile(file, []byte("token"), 0o600)
		t.Setenv("TIDEPOOL_SERVER", hs.URL)
		t.Setenv("TIDEPOOL_TOKEN_FILE", file)
		if out := fail(t, "ssh-config"); !strings.Contains(out, "no") {
			t.Errorf("%s refused = %q", path, out)
		}
		hs.Close()
	}
	// No home directory to write under.
	sshConfigAPI(t, "h", 22)
	t.Setenv("HOME", "")
	if out := fail(t, "ssh-config", "--write"); !strings.Contains(out, "home directory") {
		t.Errorf("no home = %q", out)
	}
}

func TestSSHConfigCommand(t *testing.T) {
	t.Parallel()
	c := &SSHConfigCommand{}
	if c.Synopsis() == "" || c.AutocompleteFlags()["--file"] == nil || c.AutocompleteFlags()["--server"] == nil ||
		!strings.Contains(c.Help(), "--write") {
		t.Errorf("ssh-config's metadata: %q", c.Help())
	}
}

// TestSSHConfigRejectsAnUnsafeGateway sets the environment, so it isn't
// parallel.
func TestSSHConfigRejectsAnUnsafeGateway(t *testing.T) {
	sshConfigAPI(t, "evil.example.com\n  ProxyCommand touch /tmp/x", 22)
	if out := fail(t, "ssh-config"); !strings.Contains(out, "can't go in an ssh_config") {
		t.Errorf("an unsafe gateway host = %q", out)
	}
	if out := fail(t, "ssh-config", "--json"); !strings.Contains(out, "can't go in an ssh_config") {
		t.Errorf("an unsafe gateway host as JSON = %q", out)
	}
}

func TestCheckSSHConfig(t *testing.T) {
	t.Parallel()
	gw := gen.Gateway{Host: "tidepool.example.com", Port: 22}
	good := sshHost{Host: "brave-otter", HostName: "brave-otter", Port: 22, User: "vera", ProxyJump: "vera@tidepool.example.com",
		HostKeyAlias: "tidepool.example.com"}
	if err := checkSSHConfig(gw, []sshHost{good}); err != nil {
		t.Errorf("good entries: %v", err)
	}
	for _, h := range []string{"bad_host", "a b", "[2001:db8::1]", ""} {
		if err := checkSSHConfig(gen.Gateway{Host: h, Port: 22}, nil); err == nil {
			t.Errorf("gateway host %q passed", h)
		}
	}
	for _, mutate := range []func(*sshHost){
		func(h *sshHost) { h.Host = "brave otter" },
		func(h *sshHost) { h.HostName = "brave-otter\n  ProxyCommand x" },
		func(h *sshHost) { h.User = "vera\tx" },
		func(h *sshHost) { h.ProxyJump = "vera@gw\r" },
		func(h *sshHost) { h.HostKeyAlias = "gw\x00" },
		func(h *sshHost) { h.User = "" },
	} {
		bad := good
		mutate(&bad)
		if err := checkSSHConfig(gw, []sshHost{good, bad}); err == nil {
			t.Errorf("%+v passed", bad)
		}
	}
}

func TestGatewayAddr(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		host        string
		port        int
		jump, alias string
	}{
		{"tidepool.example.com", 22, "tidepool.example.com", "tidepool.example.com"},
		{"tidepool.example.com", 2222, "tidepool.example.com:2222", "[tidepool.example.com]:2222"},
		{"2001:db8::1", 22, "[2001:db8::1]:22", "2001:db8::1"},
		{"2001:db8::1", 2222, "[2001:db8::1]:2222", "[2001:db8::1]:2222"},
	} {
		jump, alias := gatewayAddr(gen.Gateway{Host: tc.host, Port: tc.port})
		if jump != tc.jump || alias != tc.alias {
			t.Errorf("%s %d = %q, %q", tc.host, tc.port, jump, alias)
		}
	}
}
