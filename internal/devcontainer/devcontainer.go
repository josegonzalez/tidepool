// Package devcontainer is the record of an owner's devcontainer that
// sessions enter (§7.20.3). The agent's devcontainer step writes it,
// one file per account named by its uid in Dir, which only root may
// change; Tidepool's login shell and the direct session recorder read
// it and run the session in the container with `docker exec`.
//
// Every field is checked when the file is read as well as when it is
// written, and none passes through a shell: the container id and remote
// user are arguments of docker's, the workspace an argument of the
// session's script, and the remote environment reaches docker through
// an env file on an inherited descriptor, so no value is in a process's
// arguments or the docker CLI's own environment. The file is root's and
// readable by the account's group alone (0440), since the remote
// environment may hold secrets.
package devcontainer

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// Dir holds each account's record, a file named by its uid.
const Dir = "/etc/tidepool/devcontainers"

// MaxFile is the most a record's file holds.
const MaxFile = 256 << 10

// MaxEnv is the most remote variables a record holds.
const MaxEnv = 256

// UserCAFile is where the agent writes the keys of Tidepool's SSH CA,
// one per line, which sshd trusts for users' certificates (§7.11.3).
const UserCAFile = "/etc/ssh/tidepool_user_ca.pub"

// HostExtension is the certificate extension the gateway adds to a
// hop's certificate for a connection to the server itself (`--host-shell`,
// "host shell"): a session whose login presented it, signed by
// Tidepool's SSH CA, isn't taken into the container. sshd ignores
// extensions it doesn't know.
const HostExtension = "host@tidepool"

// Record is an account's devcontainer: the container the step built
// and started, or why there is none.
type Record struct {
	// UID is the account's uid, which names the file.
	UID int `json:"uid"`
	// Container is the container's id, hex.
	Container string `json:"container,omitempty"`
	// RemoteUser is the user sessions run as in the container, and
	// Workspace the folder they start in.
	RemoteUser string `json:"remote_user,omitempty"`
	Workspace  string `json:"workspace,omitempty"`
	// LocalFolder is the repository's folder on the server, which the
	// devcontainer CLI labels the container with
	// (devcontainer.local_folder), so the agent finds a rebuilt one.
	LocalFolder string `json:"local_folder,omitempty"`
	// Env is the devcontainer's remoteEnv, as NAME=value, sorted.
	Env []string `json:"env,omitempty"`
	// Error, when set, is why the server has no running devcontainer
	// though its repository has one: the build failed or couldn't run,
	// or sessions can't run in what it made. The other fields are then
	// empty, LocalFolder aside, by which the agent finds a container
	// the owner started since.
	Error string `json:"error,omitempty"`
}

var (
	containerRE = regexp.MustCompile(`^[0-9a-f]{12,64}$`)
	// userRE is a user name or a uid, as docker exec -u takes it,
	// without the group: no separator, space or control character.
	userRE  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
	envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

// maxError is the most of a record's error kept.
const maxError = 1024

// ErrUntrusted means a record's file or its folder isn't one only root
// may change.
var ErrUntrusted = errors.New("devcontainer: the record's file isn't one root keeps")

// validFolder checks LocalFolder, when it is set.
func (r Record) validFolder() error {
	if r.LocalFolder != "" && (!path.IsAbs(r.LocalFolder) || len(r.LocalFolder) > 4096 ||
		strings.ContainsAny(r.LocalFolder, "\x00\n\r")) {
		return fmt.Errorf("devcontainer: the local folder %q isn't an absolute path", cut(r.LocalFolder))
	}
	return nil
}

// Validate reports whether the record is one sessions may use.
func (r Record) Validate() error {
	if r.UID < 0 {
		return errors.New("devcontainer: a uid can't be negative")
	}
	if r.Error != "" {
		if r.Container != "" || r.RemoteUser != "" || r.Workspace != "" || len(r.Env) > 0 {
			return errors.New("devcontainer: a record with an error names no container")
		}
		if len(r.Error) > maxError || strings.ContainsRune(r.Error, 0) {
			return errors.New("devcontainer: the error is too long or holds a NUL")
		}
		return r.validFolder()
	}
	if !containerRE.MatchString(r.Container) {
		return errors.New("devcontainer: the container id isn't hex")
	}
	if !userRE.MatchString(r.RemoteUser) {
		return fmt.Errorf("devcontainer: the remote user %q isn't one sessions can run as", cut(r.RemoteUser))
	}
	if !path.IsAbs(r.Workspace) || len(r.Workspace) > 4096 || strings.ContainsAny(r.Workspace, "\x00\n\r") {
		return fmt.Errorf("devcontainer: the workspace %q isn't an absolute path", cut(r.Workspace))
	}
	if err := r.validFolder(); err != nil {
		return err
	}
	if len(r.Env) > MaxEnv {
		return fmt.Errorf("devcontainer: more than %d remote variables", MaxEnv)
	}
	for _, kv := range r.Env {
		name, value, ok := strings.Cut(kv, "=")
		if !ok || !envName.MatchString(name) || !Passable(value) {
			return fmt.Errorf("devcontainer: %q isn't a variable", cut(kv))
		}
	}
	return nil
}

// cut is s cut short to be shown.
func cut(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}

// File is the file in dir that holds the record of the account with
// the uid.
func File(dir string, uid int) string { return filepath.Join(dir, strconv.Itoa(uid)) }

// Marshal is the record's file, once the record is valid.
func Marshal(r Record) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxFile {
		return nil, errors.New("devcontainer: the record is too large")
	}
	return append(b, '\n'), nil
}

// RootOnly reports whether root owns the file and nobody else may write
// it.
func RootOnly(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && info.Mode().Perm()&0o022 == 0
}

// Read reads the record of the account with the uid from dir: the file
// and its folder must be ones trusted says only root may change (RootOnly
// when nil), and the record valid and the account's. A missing file is
// fs.ErrNotExist.
func Read(dir string, uid int, trusted func(os.FileInfo) bool) (Record, error) {
	if trusted == nil {
		trusted = RootOnly
	}
	file := File(dir, uid)
	f, err := os.Open(file) //nolint:gosec // G304: the agent's own file, checked below
	if err != nil {
		return Record{}, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return Record{}, err
	}
	if !trusted(info) || !info.Mode().IsRegular() {
		return Record{}, ErrUntrusted
	}
	if d, err := os.Stat(dir); err != nil || !trusted(d) || !d.IsDir() {
		return Record{}, ErrUntrusted
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxFile+1))
	if err != nil {
		return Record{}, err
	}
	if len(b) > MaxFile {
		return Record{}, errors.New("devcontainer: the record is too large")
	}
	var r Record
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Record{}, fmt.Errorf("devcontainer: the record can't be read: %w", err)
	}
	if r.UID != uid {
		return Record{}, errors.New("devcontainer: the record is another account's")
	}
	return r, r.Validate()
}

// Up is what `devcontainer up` prints last on success.
type Up struct {
	Outcome               string `json:"outcome"`
	ContainerID           string `json:"containerId"`
	RemoteUser            string `json:"remoteUser"`
	RemoteWorkspaceFolder string `json:"remoteWorkspaceFolder"`
}

// ParseUp finds the result `devcontainer up` printed in its output: the
// last line that is a JSON object with an outcome.
func ParseUp(output string) (Up, bool) {
	lines := strings.Split(output, "\n")
	for _, line := range slices.Backward(lines) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var u Up
		if json.Unmarshal([]byte(line), &u) == nil && u.Outcome != "" {
			return u, true
		}
	}
	return Up{}, false
}

// Configuration is what sessions need of the merged configuration of a
// container.
type Configuration struct {
	// RemoteUser is its remoteUser, or its containerUser, "" when it
	// names neither: the container's own user is the remote one then.
	RemoteUser string
	// Workspace is its workspace folder in the container.
	Workspace string
	// RemoteEnv is its remoteEnv. A variable whose value is null is
	// left out, as the CLI leaves it unset.
	RemoteEnv map[string]string
}

// ReadConfiguration reads what `devcontainer read-configuration
// --include-merged-configuration` prints.
func ReadConfiguration(out []byte) (Configuration, error) {
	type config struct {
		RemoteUser    string             `json:"remoteUser"`
		ContainerUser string             `json:"containerUser"`
		RemoteEnv     map[string]*string `json:"remoteEnv"`
	}
	var doc struct {
		Merged    config `json:"mergedConfiguration"`
		Config    config `json:"configuration"`
		Workspace struct {
			Folder string `json:"workspaceFolder"`
		} `json:"workspace"`
	}
	if err := json.Unmarshal(lastObject(out), &doc); err != nil {
		return Configuration{}, fmt.Errorf("devcontainer: the configuration can't be read: %w", err)
	}
	src := doc.Merged.RemoteEnv
	if src == nil {
		src = doc.Config.RemoteEnv
	}
	c := Configuration{Workspace: doc.Workspace.Folder, RemoteEnv: map[string]string{},
		RemoteUser: cmp.Or(doc.Merged.RemoteUser, doc.Merged.ContainerUser, doc.Config.RemoteUser, doc.Config.ContainerUser)}
	for k, v := range src {
		if v != nil {
			c.RemoteEnv[k] = *v
		}
	}
	return c, nil
}

// lastObject is the last line of out that starts a JSON object, or out
// when none does: the CLI may print log lines before it.
func lastObject(out []byte) []byte {
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), MaxFile*4)
	var last []byte
	for sc.Scan() {
		if line := bytes.TrimSpace(sc.Bytes()); bytes.HasPrefix(line, []byte("{")) {
			last = slices.Clone(line)
		}
	}
	if last == nil {
		return out
	}
	return last
}

// containerEnvRE is a ${containerEnv:NAME} or ${containerEnv:NAME:default}
// reference in a remote variable's value.
var containerEnvRE = regexp.MustCompile(`\$\{containerEnv:([A-Za-z_][A-Za-z0-9_]*)(?::([^}]*))?\}`)

// Resolve gives each remote variable its value in the container: its
// ${containerEnv:NAME} references take the container's variables
// (containerEnv, as NAME=value), or their default. A variable that
// still holds a ${...} reference, whose name isn't a variable's, or
// whose value can't pass into the container (a line break, or longer
// than 32 KiB) is left out and named in skipped, and expanding it stops
// there, so many references to a long variable stay small. The result is
// sorted, and ends at MaxEnv variables.
func Resolve(remote map[string]string, containerEnv []string) (env, skipped []string) {
	cenv := map[string]string{}
	for _, kv := range containerEnv {
		if k, v, ok := strings.Cut(kv, "="); ok {
			cenv[k] = v
		}
	}
	for _, k := range slices.Sorted(maps.Keys(remote)) {
		if len(env) == MaxEnv {
			skipped = append(skipped, "and every variable after the first "+strconv.Itoa(MaxEnv))
			break
		}
		v, ok := expand(remote[k], cenv)
		if !ok || !envName.MatchString(k) || strings.Contains(v, "${") || !Passable(v) {
			skipped = append(skipped, k)
			continue
		}
		env = append(env, k+"="+v)
	}
	slices.Sort(env)
	return env, skipped
}

// expand gives v's ${containerEnv:NAME} references their values. It
// stops, ok false, once the value is longer than maxEnvValue.
func expand(v string, cenv map[string]string) (string, bool) {
	var b strings.Builder
	for {
		m := containerEnvRE.FindStringSubmatchIndex(v)
		text, val := v, ""
		if m != nil {
			text = v[:m[0]]
			var ok bool
			if val, ok = cenv[v[m[2]:m[3]]]; !ok && m[4] >= 0 {
				val = v[m[4]:m[5]]
			}
		}
		if b.Len()+len(text)+len(val) > maxEnvValue {
			return "", false
		}
		b.WriteString(text)
		b.WriteString(val)
		if m == nil {
			return b.String(), true
		}
		v = v[m[1]:]
	}
}
