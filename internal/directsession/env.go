package directsession

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Secret variables (§7.19). The agent fetches an account's secrets from
// their stores and writes the ones that are environment variables to a
// file named by the account's uid in SecretEnvDir, which only root may
// change and only the account's own group may read. Tidepool's login
// shell adds them to the environment of the account's own shell, and
// the recorder to the session's process, so every session gets them,
// through the gateway or direct, with no change to sshd or to a file in
// the home. The recorder's own process never takes them.

// SecretEnvDir holds each account's secret variables, a file named by
// its uid, which the kernel gives the login shell, so nothing the user
// controls picks the file.
const SecretEnvDir = "/etc/tidepool/env" // #nosec G101 -- a folder's path, not a credential.

// MaxSecretEnv is the most an account's file holds, names and values:
// a process's environment has to fit in what the kernel gives execve.
// The agent's secrets step writes no more, and a larger file is read as
// none.
const MaxSecretEnv = 1 << 20

// envNameRE is a variable's name, as secrets.EnvProblem takes it.
var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// SecretEnvFile is the file in dir that holds the secret variables of
// the account with the uid.
func SecretEnvFile(dir string, uid int) string { return filepath.Join(dir, strconv.Itoa(uid)) }

// EncodeSecretEnv writes variables as the file holds them: NAME=value
// records, each ended by a NUL, which no value can hold, sorted by
// name.
func EncodeSecretEnv(vars map[string]string) []byte {
	names := make([]string, 0, len(vars))
	for k := range vars {
		names = append(names, k)
	}
	sort.Strings(names)
	var b bytes.Buffer
	for _, k := range names {
		b.WriteString(k + "=" + vars[k])
		b.WriteByte(0)
	}
	return b.Bytes()
}

// parseSecretEnv reads the records of a secret variables file, leaving
// out any whose name isn't a variable's.
func parseSecretEnv(data []byte) []string {
	var out []string
	for rec := range bytes.SplitSeq(data, []byte{0}) {
		name, _, ok := strings.Cut(string(rec), "=")
		if ok && envNameRE.MatchString(name) {
			out = append(out, string(rec))
		}
	}
	return out
}

// ReadSecretEnv reads an account's secret variables, as NAME=value, from
// a file only root may change, in a folder that is the same. A file
// that is missing or can't be trusted gives none.
func ReadSecretEnv(file string) []string { return readSecretEnv(file, rootOnly) }

// readSecretEnv is ReadSecretEnv with what makes a file or a folder
// trusted.
func readSecretEnv(file string, trusted func(os.FileInfo) bool) []string {
	f, err := os.Open(file) //nolint:gosec // G304: the agent's own file, checked below
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !trusted(info) || !info.Mode().IsRegular() {
		return nil
	}
	if dir, err := os.Stat(filepath.Dir(file)); err != nil || !trusted(dir) || !dir.IsDir() {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxSecretEnv+1))
	if err != nil || len(data) > MaxSecretEnv {
		return nil
	}
	return parseSecretEnv(data)
}

// withEnv is env with each NAME=value of add set, replacing the
// variable's earlier value.
func withEnv(env, add []string) []string {
	for _, kv := range add {
		name, _, _ := strings.Cut(kv, "=")
		env = append(without(env, name), kv)
	}
	return env
}

// secretEnv is env with the secret variables of the process's account
// added, from the options' folder (SecretEnvDir when empty).
func (o WrapOptions) secretEnv(env []string) []string {
	dir, trusted := o.SecretEnvDir, o.trusted
	if dir == "" {
		dir = SecretEnvDir
	}
	if trusted == nil {
		trusted = rootOnly
	}
	return withEnv(env, readSecretEnv(SecretEnvFile(dir, os.Getuid()), trusted))
}
