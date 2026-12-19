package mosh

import (
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Request is what a mosh client's bootstrap asks of mosh-server: the
// colors its terminal shows, the client's locale, and a command to run
// in place of the login shell.
type Request struct {
	// Colors is mosh-server's -c, the number of colors the client's
	// terminal shows, which sets the session's TERM.
	Colors int
	// Env are the client's locale variables (-l NAME=VALUE), in order.
	Env [][2]string
	// Command is the command after --, quoted for a shell; empty for
	// the login shell.
	Command string
}

// The limits of what a bootstrap may ask for.
const (
	maxCommandLine = 8 << 10
	maxCommand     = 4 << 10
	maxEnvValue    = 256
	maxColors      = 256
	defaultColors  = 8
)

// localeNames are the variables a mosh client sends with -l (mosh's
// locale_vars).
var localeNames = map[string]bool{
	"LANG": true, "LANGUAGE": true, "LC_CTYPE": true, "LC_NUMERIC": true, "LC_TIME": true, "LC_COLLATE": true,
	"LC_MONETARY": true, "LC_MESSAGES": true, "LC_PAPER": true, "LC_NAME": true, "LC_ADDRESS": true,
	"LC_TELEPHONE": true, "LC_MEASUREMENT": true, "LC_IDENTIFICATION": true, "LC_ALL": true,
}

// remoteIPPrefix starts the command of a client run with
// --experimental-remote-ip=remote, which asks the host for
// $SSH_CONNECTION before it runs mosh-server.
const remoteIPPrefix = "sh -c '[ -n \"$SSH_CONNECTION\" ]"

// errUnsupported is a bootstrap the gateway recognizes as mosh's but
// can't run; its message is the user's.
type errUnsupported string

func (e errUnsupported) Error() string { return string(e) }

// Match reports whether command is a mosh client's bootstrap: mosh-server
// (by any path) as its first word, whatever follows it, or the form a
// client sends with --experimental-remote-ip=remote. Parse then refuses
// what the gateway can't run, so a command line it can't read is refused
// rather than sent to the server.
func Match(command string) bool {
	if strings.HasPrefix(command, remoteIPPrefix) && strings.Contains(command, "mosh-server") {
		return true
	}
	// The first word ends at a blank or anything the shell treats
	// specially; quotes around it are dropped.
	first := strings.TrimLeft(command, " \t\n'\"")
	if i := strings.IndexAny(first, " \t\n;&|<>()$`'\"\\*?[#~=%{}!"); i >= 0 {
		first = first[:i]
	}
	return path.Base(first) == "mosh-server"
}

// RemoteIPCommand starts the command line a mosh client run with
// --experimental-remote-ip=remote sends: it prints $SSH_CONNECTION, then
// runs mosh-server.
const RemoteIPCommand = `sh -c '[ -n "$SSH_CONNECTION" ] && printf "\nMOSH SSH_CONNECTION %s\n" "$SSH_CONNECTION"' ; `

// CutRemoteIP returns the mosh-server command of a command line a client
// run with --experimental-remote-ip=remote sent, and whether it was one.
func CutRemoteIP(command string) (string, bool) {
	return strings.CutPrefix(command, RemoteIPCommand)
}

// Parse reads a mosh client's bootstrap command for the gateway, as
// mosh's own client writes it: mosh-server new, then -c COLORS, -s, -i
// ADDRESS, -p PORT, -v and -l NAME=VALUE options, then -- and a command.
// The gateway picks the address and port itself, so -s, -i and -p are
// read and ignored, as is -v. Anything else is refused with a message
// for the user.
func Parse(command string) (Request, error) {
	if strings.HasPrefix(command, remoteIPPrefix) {
		return Request{}, errUnsupported("mosh's --experimental-remote-ip=remote isn't supported through the Tidepool gateway; " +
			"use the default (proxy) or local")
	}
	return parse(command, "the gateway runs mosh-server itself", "the gateway")
}

// ParseDirect reads a direct mosh bootstrap's command, which the agent's
// recorder runs (§7.13.4), as Parse does, with messages that don't name
// the gateway. A client run with --experimental-remote-ip=remote is the
// caller's to cut first (CutRemoteIP).
func ParseDirect(command string) (Request, error) {
	return parse(command, "Tidepool runs mosh-server itself to record the session", "Tidepool")
}

// parse is Parse, with runner saying who runs mosh-server and who who
// refuses an option.
func parse(command, runner, who string) (Request, error) {
	if len(command) > maxCommandLine {
		return Request{}, errUnsupported("the mosh-server command line is too long")
	}
	words, err := split(command)
	if err != nil {
		return Request{}, errUnsupported(runner + " and can't read this command line: " + err.Error())
	}
	if len(words) < 2 || path.Base(words[0]) != "mosh-server" || words[1] != "new" {
		return Request{}, errUnsupported(runner + ", and only as `mosh-server new`")
	}
	r := Request{Colors: defaultColors}
	args := words[2:]
	for len(args) > 0 {
		a := args[0]
		args = args[1:]
		switch a {
		case "--":
			cmd := quote(args)
			if len(cmd) > maxCommand {
				return Request{}, errUnsupported("the mosh command is too long")
			}
			r.Command = cmd
			return r, nil
		case "-s", "-v":
			continue
		case "-c", "-i", "-p", "-l":
		default:
			return Request{}, errUnsupported(fmt.Sprintf("%s doesn't support the mosh-server option %q", who, cut(a, 32)))
		}
		if len(args) == 0 {
			return Request{}, errUnsupported(fmt.Sprintf("the mosh-server option %s needs a value", a))
		}
		v := args[0]
		args = args[1:]
		switch a {
		case "-c":
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n > maxColors {
				return Request{}, errUnsupported(fmt.Sprintf("mosh-server -c takes a number of colors from 0 to %d", maxColors))
			}
			r.Colors = n
		case "-l":
			kv, err := locale(v)
			if err != nil {
				return Request{}, err
			}
			r.Env = append(r.Env, kv)
		}
	}
	return r, nil
}

// locale reads a -l NAME=VALUE locale variable.
func locale(v string) ([2]string, error) {
	name, value, ok := strings.Cut(v, "=")
	if !ok || !localeNames[name] {
		return [2]string{}, errUnsupported(fmt.Sprintf("mosh-server -l takes a locale variable, such as LANG=en_US.UTF-8; got %q", cut(v, 64)))
	}
	if len(value) > maxEnvValue {
		return [2]string{}, errUnsupported(fmt.Sprintf("the locale variable %s is too long", name))
	}
	if !utf8.ValidString(value) {
		return [2]string{}, errUnsupported(fmt.Sprintf("the locale variable %s isn't valid UTF-8", name))
	}
	for _, r := range value {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return [2]string{}, errUnsupported(fmt.Sprintf("the locale variable %s holds a control character", name))
		}
	}
	return [2]string{name, value}, nil
}

// cut is s cut to n bytes.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// split splits a command line into words as a POSIX shell does for one
// simple command: single quotes, double quotes (with \ before $, `, ",
// \ and a line break) and backslashes outside quotes. Anything that
// would make it more than one simple command or expand, such as a ;,
// a |, a $ or a backtick outside single quotes, is an error.
func split(s string) ([]string, error) {
	var (
		words []string
		cur   strings.Builder
		in    bool
	)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ' ' || c == '\t':
			if in {
				words = append(words, cur.String())
				cur.Reset()
				in = false
			}
		case c == '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return nil, errors.New("an unclosed single quote")
			}
			cur.WriteString(s[i+1 : i+1+j])
			i += j + 1
			in = true
		case c == '"':
			i++
			for ; i < len(s) && s[i] != '"'; i++ {
				switch {
				case s[i] == '\\' && i+1 < len(s) && strings.IndexByte("$`\"\\\n", s[i+1]) >= 0:
					i++
					cur.WriteByte(s[i])
				case s[i] == '$' || s[i] == '`':
					return nil, errors.New("an expansion in double quotes")
				default:
					cur.WriteByte(s[i])
				}
			}
			if i >= len(s) {
				return nil, errors.New("an unclosed double quote")
			}
			in = true
		case c == '\\':
			if i+1 >= len(s) {
				return nil, errors.New("a trailing backslash")
			}
			i++
			cur.WriteByte(s[i])
			in = true
		case strings.IndexByte(";&|<>()$`*?[]{}~#!\n\r", c) >= 0:
			return nil, fmt.Errorf("the shell character %q", c)
		default:
			cur.WriteByte(c)
			in = true
		}
	}
	if in {
		words = append(words, cur.String())
	}
	return words, nil
}

// quote quotes words for a POSIX shell, each in single quotes, as mosh's
// client does.
func quote(words []string) string {
	q := make([]string, len(words))
	for i, w := range words {
		q[i] = "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
	}
	return strings.Join(q, " ")
}
