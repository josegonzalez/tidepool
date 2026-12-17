package commands

import (
	"fmt"
	"io"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
)

// maxEnvFile caps an environment file.
const maxEnvFile = 1 << 20

// envFileHelp describes the format readEnvFile reads.
const envFileHelp = "Each line is NAME=value, with spaces around the name and the = ignored and an optional `export ` before " +
	"the name. Blank lines and lines starting with # are skipped. A value in double quotes can span lines, as a PEM key does, " +
	`and understands \n, \t, \" and \\; one in single quotes is taken as it is and can span lines too; any other value ends ` +
	"at the end of its line, with the spaces around it trimmed."

// readEnvFile reads variables from a file, or stdin for `-`. Values are
// read from a file so they stay out of the shell's history and the
// process list. See envFileHelp for the format.
func readEnvFile(path string) (map[string]string, error) {
	r, err := command.OpenInput(path)
	if err != nil {
		return nil, command.NewUserError("can't read the environment: "+err.Error(), "")
	}
	defer func() { _ = r.Close() }()
	b, err := io.ReadAll(io.LimitReader(r, maxEnvFile+1))
	if err != nil {
		return nil, command.NewUserError("can't read the environment: "+err.Error(), "")
	}
	if len(b) > maxEnvFile {
		return nil, command.NewUserError(fmt.Sprintf("the environment is over %d bytes", maxEnvFile), "")
	}
	env, err := parseEnvFile(string(b))
	if err != nil {
		return nil, command.NewUserError("the environment "+err.Error(), envFileHelp)
	}
	return env, nil
}

// parseEnvFile reads the variables of an environment file.
func parseEnvFile(s string) (map[string]string, error) {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	out := map[string]string{}
	// nextLine is what follows the line break at i, or "".
	nextLine := func(s string, i int) string {
		if i < len(s) {
			return s[i+1:]
		}
		return ""
	}
	for line := 1; s != ""; line++ {
		eol := strings.IndexByte(s, '\n')
		if eol < 0 {
			eol = len(s)
		}
		text := strings.TrimSpace(s[:eol])
		if text == "" || strings.HasPrefix(text, "#") {
			s = nextLine(s, eol)
			continue
		}
		eq := strings.IndexByte(s[:eol], '=')
		name := ""
		if eq >= 0 {
			name = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s[:eq]), "export "))
		}
		if name == "" || strings.ContainsAny(name, " \t\"'") {
			return nil, fmt.Errorf("line %d isn't NAME=value", line)
		}
		rest := strings.TrimLeft(s[eq+1:], " \t")
		if rest == "" || (rest[0] != '"' && rest[0] != '\'') {
			end := strings.IndexByte(rest, '\n')
			if end < 0 {
				end = len(rest)
			}
			out[name] = strings.TrimSpace(rest[:end])
			s = nextLine(rest, end)
			continue
		}
		start := line
		value, after, err := unquote(rest[1:], rest[0])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", start, err)
		}
		// The closing quote's line, and what follows the quote on it.
		line += strings.Count(rest[:len(rest)-len(after)], "\n")
		end := strings.IndexByte(after, '\n')
		if end < 0 {
			end = len(after)
		}
		if t := strings.TrimSpace(after[:end]); t != "" && !strings.HasPrefix(t, "#") {
			return nil, fmt.Errorf("line %d: only a # comment can follow a quoted value", line)
		}
		out[name] = value
		s = nextLine(after, end)
	}
	return out, nil
}

// unquote reads a quoted value from s, which starts after the opening
// quote, up to the closing one, returning the value and what follows the
// closing quote.
func unquote(s string, quote byte) (string, string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == quote:
			return b.String(), s[i+1:], nil
		case c == '\\' && quote == '"' && i+1 < len(s):
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case '"', '\\':
				b.WriteByte(s[i])
			default:
				b.WriteByte('\\')
				b.WriteByte(s[i])
			}
		default:
			b.WriteByte(c)
		}
	}
	return "", "", fmt.Errorf("the value's %c quote isn't closed", quote)
}
