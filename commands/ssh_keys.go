package commands

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/josegonzalez/cli-skeleton/command"
	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
)

// maxKeyFile caps what is read of a key file: far more than a public
// key, so that a private key given by mistake is named as one.
const maxKeyFile = 64 << 10

// privateKey matches what private key files hold: PEM's and ssh.com's
// armor, PuTTY's header and section, and the start of OpenSSH's format in
// base64, for a key pasted without its armor.
var privateKey = regexp.MustCompile(`(?i:begin [a-z0-9 ]*private key|putty-user-key-file|private-lines:)|b3BlbnNzaC1rZXktdjE`)

// sshPublicKey is a public key the user gave.
type sshPublicKey struct {
	// Line is the key in authorized_keys form, without its comment,
	// written from the parsed key and never copied from the input.
	Line        string
	Fingerprint string
	Comment     string
}

// sshKeys returns the caller's SSH keys.
func (c *apiCommand) sshKeys() ([]gen.SSHKey, error) {
	var list gen.SSHKeyList
	if err := c.call(http.MethodGet, "/api/me/keys", nil, &list); err != nil {
		return nil, err
	}
	return list.Items, nil
}

// holdsPrivateKey reports whether data has a private key in it. Windows
// tools may write UTF-16, whose text has NULs between the characters.
func holdsPrivateKey(data []byte) bool {
	return privateKey.Match(bytes.ReplaceAll(data, []byte{0}, nil))
}

// privateKeyArgument refuses a private key given as arguments themselves,
// as with "$(cat id_ed25519)", without repeating it. It looks at them
// before the flags are parsed, since a flag that isn't one is repeated in
// the parser's error, and at all of them together, since the shell may have
// split the key.
func (c *apiCommand) privateKeyArgument(args []string) bool {
	if !holdsPrivateKey([]byte(strings.Join(args, " "))) {
		return false
	}
	c.Ui.Error("the arguments hold a private key, which was not sent anywhere")
	c.Ui.Info("It may now be in your shell's history. Pass the name of the public key's file, usually ending in .pub.")
	return true
}

// maxShownArgument is the longest argument an error repeats.
const maxShownArgument = 128

// showable reports whether an error can repeat an argument: one that is
// long or has several lines may be a key rather than the name of one.
func showable(arg string) bool {
	return utf8.RuneCountInString(arg) <= maxShownArgument && !strings.ContainsAny(arg, "\r\n")
}

// readPublicKey reads one SSH public key from the file at path, or from
// stdin for -. A private key is refused, and no error repeats what was
// read, since it may be one.
func (c *apiCommand) readPublicKey(path string) (sshPublicKey, error) {
	var in io.Reader = os.Stdin
	from := "standard input"
	if path == "-" {
		if c.tokenFile == "-" {
			return sshPublicKey{}, command.NewUserError("the key and the API token can't both come from standard input", "Put one of them in a file.")
		}
	} else {
		from = path
		if !showable(path) {
			from = "the file"
		}
		f, err := os.Open(path) //nolint:gosec // G304: the user names the file
		if err != nil {
			if pe, ok := errors.AsType[*os.PathError](err); ok && !showable(path) {
				return sshPublicKey{}, command.NewUserError("can't read the key: "+pe.Err.Error(), "Pass the name of the key's file, not the key itself.")
			}
			return sshPublicKey{}, command.NewUserError("can't read the key: "+err.Error(), "")
		}
		defer func() { _ = f.Close() }()
		in = f
	}
	data, err := io.ReadAll(io.LimitReader(in, maxKeyFile+1))
	if err != nil {
		if pe, ok := errors.AsType[*os.PathError](err); ok {
			err = pe.Err
		}
		return sshPublicKey{}, command.NewUserError("can't read the key from "+from+": "+err.Error(), "")
	}
	return parsePublicKey(from, data)
}

// parsePublicKey returns the one public key data, read from from, holds.
func parsePublicKey(from string, data []byte) (sshPublicKey, error) {
	if holdsPrivateKey(data) {
		return sshPublicKey{}, command.NewUserError(from+" holds a private key, which was not sent anywhere",
			"Pass the public key, usually the file of the same name ending in .pub. `ssh-keygen -y -f <private key>` prints it.")
	}
	if len(data) > maxKeyFile {
		return sshPublicKey{}, command.NewUserError(from+" is too large to be an SSH public key", "Pass a file such as ~/.ssh/id_ed25519.pub.")
	}
	text, ok := plainText(data)
	if !ok {
		return sshPublicKey{}, command.NewUserError(from+" isn't plain text", "Pass a file such as ~/.ssh/id_ed25519.pub.")
	}
	if strings.Contains(text, "BEGIN SSH2 PUBLIC KEY") {
		return sshPublicKey{}, command.NewUserError(from+" holds a public key in the SSH2 format, not OpenSSH's",
			"Convert it with `ssh-keygen -i -f <file>`.")
	}
	var lines []string
	for line := range strings.Lines(text) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	switch {
	case len(lines) == 0:
		return sshPublicKey{}, command.NewUserError(from+" holds no key", "Pass a file such as ~/.ssh/id_ed25519.pub.")
	case len(lines) > 1:
		return sshPublicKey{}, command.NewUserError(from+" must hold a single SSH public key, on one line", "Pass a file such as ~/.ssh/id_ed25519.pub.")
	}
	pub, fingerprint, comment, err := auth.ParsePublicKey(lines[0])
	if err != nil {
		msg := err.Error()
		if ie, ok := errors.AsType[*auth.InputError](err); ok {
			msg = ie.Msg
		}
		return sshPublicKey{}, command.NewUserError("the key in "+from+" "+msg, "")
	}
	return sshPublicKey{Line: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), Fingerprint: fingerprint, Comment: strings.TrimSpace(comment)}, nil
}

// plainText returns data as text, without a byte order mark. Text in
// UTF-16 has to start with one, as Windows PowerShell writes it.
func plainText(data []byte) (string, bool) {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(data, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
	case bytes.HasPrefix(data, []byte{0xfe, 0xff}):
		order = binary.BigEndian
	default:
		return strings.TrimPrefix(string(data), "\ufeff"), !bytes.Contains(data, []byte{0})
	}
	units := make([]uint16, 0, len(data)/2)
	for unit := range slices.Chunk(data[2:], 2) {
		if len(unit) < 2 {
			return "", false
		}
		units = append(units, order.Uint16(unit))
	}
	return string(utf16.Decode(units)), true
}

// findSSHKey returns the key of keys that arg names: by its id, then by
// its fingerprint, with or without SHA256:, then by its name. Names
// aren't unique, so one that several keys have is refused.
func findSSHKey(keys []gen.SSHKey, arg string) (gen.SSHKey, error) {
	const hint = "List your keys with `tidepool ssh-keys list`."
	if arg == "" {
		return gen.SSHKey{}, command.NewUserError("no SSH key given", hint)
	}
	for _, k := range keys {
		if k.Id == arg {
			return k, nil
		}
	}
	var named []gen.SSHKey
	for _, k := range keys {
		if k.Fingerprint == arg || k.Fingerprint == "SHA256:"+arg {
			return k, nil
		}
		if stringValue(k.Name) == arg {
			named = append(named, k)
		}
	}
	switch len(named) {
	case 0:
		if !showable(arg) {
			return gen.SSHKey{}, command.NewUserError("you have no such SSH key", hint)
		}
		return gen.SSHKey{}, command.NewUserError(fmt.Sprintf("you have no SSH key %q", arg), hint)
	case 1:
		return named[0], nil
	}
	msg := fmt.Sprintf("%d of your SSH keys are named %q:", len(named), arg)
	for _, k := range named {
		msg += fmt.Sprintf("\n  %s  %s", k.Id, k.Fingerprint)
	}
	return gen.SSHKey{}, command.NewUserError(msg, "Name the key by its id or fingerprint.")
}
