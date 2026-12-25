package agent

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// SSHHostKeyDir holds sshd's host keys, as ssh-keygen -A makes them:
// ssh_host_<type>_key with its public half beside it in .pub.
const SSHHostKeyDir = "/etc/ssh"

// maxHostKeys is the most host keys a report names, as the control
// server takes.
const maxHostKeys = 16

// hostKeyTypes are the key types the control server pins.
var hostKeyTypes = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSA}

// readHostKeys reads sshd's public host keys, of the types the control
// server pins, in authorized_keys form without their comments, sorted:
// the set compares equal while the keys don't change. files are the public
// keys to read; those in SSHHostKeyDir when there are none, or none of
// them holds a key.
func readHostKeys(sys System, files ...string) []string {
	if out := publicKeys(sys, files); len(out) > 0 {
		return out
	}
	entries, err := sys.ReadDir(SSHHostKeyDir)
	if err != nil {
		return nil
	}
	files = nil
	for _, e := range entries {
		if name := e.Name(); strings.HasPrefix(name, "ssh_host_") && strings.HasSuffix(name, "_key.pub") {
			files = append(files, SSHHostKeyDir+"/"+name)
		}
	}
	return publicKeys(sys, files)
}

// publicKeys are the keys in files, as readHostKeys returns them.
func publicKeys(sys System, files []string) []string {
	var out []string
	for _, f := range files {
		b, err := sys.ReadFile(f)
		if err != nil {
			continue
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey(b)
		if err != nil || !slices.Contains(hostKeyTypes, pub.Type()) {
			continue
		}
		out = append(out, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))))
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > maxHostKeys {
		out = out[:maxHostKeys]
	}
	return out
}

// hostKeyReporter reports sshd's host keys over the tunnel (§7.11.7):
// when a tunnel opens, after the sshd step, which may have made them,
// and with each heartbeat when they changed, so a regenerated key is
// pinned before the gateway is refused for it. Every resendEvery-th
// heartbeat sends them unchanged too: a report the control server
// couldn't store, or ignored as too soon after the last change, is
// taken from a later one.
type hostKeyReporter struct {
	sys System
	out *sender
	mu  sync.Mutex
	// on says the tunnel's control server takes host keys: one that
	// runs the agent's version. An older one closes the tunnel on a
	// message it doesn't know, and the agent upgrades or downgrades to
	// its version first.
	on bool
	// sent is the set the tunnel took last.
	sent string
	// beats counts the tunnel's heartbeats.
	beats int
	// files are the public keys sshd's settings name, on a registered
	// host; none reads those in SSHHostKeyDir.
	files []string
}

// resendEvery is how many heartbeats pass between resends of unchanged
// keys.
const resendEvery = 10

// reset starts a new tunnel, which hasn't had the keys yet.
func (r *hostKeyReporter) reset(on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.on, r.sent, r.beats, r.files = on, "", 0, nil
}

// use turns the reporter on for a registered host, with the public keys of
// the host keys that sshd's settings name (nil when they can't be read),
// and reports them.
func (r *hostKeyReporter) use(files []string) {
	r.mu.Lock()
	r.on, r.files = true, files
	r.mu.Unlock()
	r.report()
}

// sshdKeyFiles asks sshd which host keys it uses and returns the files of
// their public halves. A registered host's sshd is its operator's, whose
// keys can be anywhere, and one left in /etc/ssh, as by an image, needn't
// be used. It returns nil when sshd can't say.
func (s steps) sshdKeyFiles(ctx context.Context) []string {
	sshd, err := s.sys.LookPath("sshd")
	if err != nil {
		return nil
	}
	conf, err := s.showSSHD(ctx, sshd)
	if err != nil {
		return nil
	}
	var out []string
	for line := range strings.Lines(conf) {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), " "); ok && strings.EqualFold(k, "HostKey") {
			out = append(out, v+".pub")
		}
	}
	return out
}

// heartbeat reports the keys with a heartbeat: when they changed, and
// every resendEvery-th time even when they didn't.
func (r *hostKeyReporter) heartbeat() {
	r.mu.Lock()
	r.beats++
	if r.beats%resendEvery == 0 {
		r.sent = ""
	}
	r.mu.Unlock()
	r.report()
}

// report sends the keys when they differ from what the tunnel took.
func (r *hostKeyReporter) report() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.on {
		return
	}
	keys := readHostKeys(r.sys, r.files...)
	if len(keys) == 0 {
		return
	}
	set := strings.Join(keys, "\n")
	if set == r.sent {
		return
	}
	if r.out.sendRaw(tunnel.MessageHostKeys, hostKeysBody(keys)) {
		r.sent = set
	}
}

// hostKeysBody is the host_keys message naming keys. A message over the
// type's limit closes the tunnel, so the last keys, RSA ones as they
// sort last, are left out until it fits.
func hostKeysBody(keys []string) []byte {
	b, _ := json.Marshal(gen.AgentHostKeysMessage{Keys: keys})
	for len(b) > tunnel.MaxHostKeysBody && len(keys) > 1 {
		keys = keys[:len(keys)-1]
		b, _ = json.Marshal(gen.AgentHostKeysMessage{Keys: keys})
	}
	return b
}
