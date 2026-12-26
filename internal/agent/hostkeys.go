package agent

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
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

// readHostKeys reads sshd's public host keys in SSHHostKeyDir, of the
// types the control server pins, in authorized_keys form without their
// comments, sorted: the set compares equal while the keys don't change.
func readHostKeys(sys System) []string {
	entries, err := sys.ReadDir(SSHHostKeyDir)
	if err != nil {
		return nil
	}
	var found []ssh.PublicKey
	for _, e := range entries {
		if name := e.Name(); strings.HasPrefix(name, "ssh_host_") && strings.HasSuffix(name, "_key.pub") {
			found = append(found, publicKey(sys, SSHHostKeyDir+"/"+name))
		}
	}
	return keyLines(found)
}

// namedHostKeys are the keys of the files that sshd's HostKey settings
// name, as readHostKeys returns them: from the public half beside one, or
// from the key itself when there is none. A file that isn't there is left
// out, as sshd does with the defaults it names.
func namedHostKeys(sys System, files []string) []string {
	var found []ssh.PublicKey
	for _, f := range files {
		pub := publicKey(sys, f+".pub")
		if pub == nil {
			// With HostKeyAgent the setting names the public key itself.
			pub = publicKey(sys, f)
		}
		if pub == nil {
			pub = privateKeysPublic(sys, f)
		}
		found = append(found, pub)
	}
	return keyLines(found)
}

// publicKey is the public key in the file, nil when it holds none.
func publicKey(sys System, file string) ssh.PublicKey {
	b, err := sys.ReadFile(file)
	if err != nil {
		return nil
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		return nil
	}
	return pub
}

// privateKeysPublic is the public half of the private key in the file, nil
// when it holds none. An encrypted key gives it too, in OpenSSH's format.
func privateKeysPublic(sys System, file string) ssh.PublicKey {
	b, err := sys.ReadFile(file)
	if err != nil {
		return nil
	}
	key, err := ssh.ParsePrivateKey(b)
	if locked, ok := errors.AsType[*ssh.PassphraseMissingError](err); ok {
		return locked.PublicKey
	}
	if err != nil {
		return nil
	}
	return key.PublicKey()
}

// keyLines are the keys that the control server pins, nil ones left out, as
// readHostKeys returns them.
func keyLines(found []ssh.PublicKey) []string {
	var out []string
	for _, pub := range found {
		if pub != nil && slices.Contains(hostKeyTypes, pub.Type()) {
			out = append(out, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))))
		}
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
	// host is set for a registered host, whose keys are those in files,
	// which sshd's settings name. files stays when sshd can't say, also over
	// tunnels, and nothing is reported until it could once.
	host  bool
	files []string
}

// resendEvery is how many heartbeats pass between resends of unchanged
// keys.
const resendEvery = 10

// reset starts a new tunnel, which hasn't had the keys yet.
func (r *hostKeyReporter) reset(on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.on, r.sent, r.beats, r.host = on, "", 0, false
}

// use turns the reporter on for a registered host, with the files that
// sshd's settings name as its host keys, nil when sshd can't say, and
// reports them.
func (r *hostKeyReporter) use(files []string) {
	r.mu.Lock()
	r.on, r.host = true, true
	if files != nil {
		r.files = files
	}
	r.mu.Unlock()
	r.report()
}

// sshdKeyFiles asks sshd which host keys it uses and returns their files.
// A registered host's sshd is its operator's, whose keys can be anywhere,
// and one left in /etc/ssh, as by an image, needn't be used. The key that
// runSSHD may give sshd for the question isn't one of them.
func (s steps) sshdKeyFiles(ctx context.Context) ([]string, error) {
	sshd, err := s.sys.LookPath("sshd")
	if err != nil {
		return nil, err
	}
	conf, err := s.showSSHD(ctx, sshd)
	if err != nil {
		return nil, err
	}
	out := s.keyFiles(conf)
	if len(out) == 0 {
		return nil, errors.New("sshd names no host keys")
	}
	return out, nil
}

// keyFiles are the host keys that sshd's settings conf name, but for the
// agent's own.
func (s steps) keyFiles(conf string) []string {
	// sshd names it from the root, also when the state directory isn't.
	own, _ := filepath.Abs(filepath.Join(s.stateDir, checkKeyName))
	var out []string
	for line := range strings.Lines(conf) {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), " "); ok && strings.EqualFold(k, "HostKey") && v != own {
			out = append(out, v)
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
	var keys []string
	if r.host {
		keys = namedHostKeys(r.sys, r.files)
	} else {
		keys = readHostKeys(r.sys)
	}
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
