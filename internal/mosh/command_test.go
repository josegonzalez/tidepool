package mosh

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestMatch(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		command string
		want    bool
	}{
		{"mosh-server 'new' '-c' '256' '-s' '-l' 'LANG=en_US.UTF-8'", true},
		{"/usr/local/bin/mosh-server new", true},
		{"'mosh-server' new", true},
		{`sh -c '[ -n "$SSH_CONNECTION" ] && printf "\nMOSH SSH_CONNECTION %s\n" "$SSH_CONNECTION"' ; mosh-server 'new'`, true},
		// A command line Parse refuses still matches, so it is refused
		// and audited rather than run on the server.
		{"mosh-server new; rm -rf /", true},
		{"mosh-server; true 'new' '-c' '8'", true},
		{"mosh-server 'new", true},
		{"/opt/mosh-server|cat", true},
		{"echo mosh-server", false},
		{"mosh-server-wrapper new", false},
		{"", false},
		{"bash -lc 'mosh-server new'", false},
	} {
		if got := Match(tc.command); got != tc.want {
			t.Errorf("Match(%q) = %v, want %v", tc.command, got, tc.want)
		}
	}
}

func TestParse(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		command string
		want    Request
		err     string
	}{
		{name: "mosh's own client", command: "mosh-server 'new' '-c' '256' '-s' '-l' 'LANG=en_US.UTF-8' '-l' 'LC_ALL=C.UTF-8'",
			want: Request{Colors: 256, Env: [][2]string{{"LANG", "en_US.UTF-8"}, {"LC_ALL", "C.UTF-8"}}}},
		{name: "defaults", command: "mosh-server new", want: Request{Colors: defaultColors}},
		{name: "ignored options", command: "mosh-server new -v -i 10.0.0.1 -p 60001:60010 -c 0",
			want: Request{Colors: 0}},
		{name: "a command", command: `mosh-server 'new' '-c' '8' '--' 'tmux' 'new' '-s' 'it'\''s'`,
			want: Request{Colors: 8, Command: `'tmux' 'new' '-s' 'it'\''s'`}},
		{name: "an empty command", command: "mosh-server new --", want: Request{Colors: defaultColors}},
		{name: "double quotes", command: `mosh-server new -l "LANG=en_US.UTF-8" -- "a\"b"`,
			want: Request{Colors: defaultColors, Env: [][2]string{{"LANG", "en_US.UTF-8"}}, Command: `'a"b'`}},
		{name: "backslash", command: `mosh-server new -- a\ b`, want: Request{Colors: defaultColors, Command: `'a b'`}},
		{name: "remote ip", command: `sh -c '[ -n "$SSH_CONNECTION" ] && printf x' ; mosh-server new`, err: "experimental-remote-ip"},
		{name: "too long", command: "mosh-server new -- " + strings.Repeat("a", maxCommandLine), err: "too long"},
		{name: "long command", command: "mosh-server new -- " + strings.Repeat("a ", maxCommand/2), err: "command is too long"},
		{name: "unreadable", command: "mosh-server new $(id)", err: "can't read"},
		{name: "not new", command: "mosh-server old", err: "only as"},
		{name: "alone", command: "mosh-server", err: "only as"},
		{name: "unknown option", command: "mosh-server new -x", err: `option "-x"`},
		{name: "missing value", command: "mosh-server new -c", err: "needs a value"},
		{name: "bad colors", command: "mosh-server new -c 1000", err: "number of colors"},
		{name: "not a number", command: "mosh-server new -c many", err: "number of colors"},
		{name: "not a locale", command: "mosh-server new -l PATH=/tmp", err: "locale variable"},
		{name: "no equals", command: "mosh-server new -l LANG", err: "locale variable"},
		{name: "long locale", command: "mosh-server new -l LANG=" + strings.Repeat("a", maxEnvValue+1), err: "too long"},
		{name: "control in locale", command: "mosh-server new -l 'LANG=a\tb'", err: "control character"},
		{name: "C1 control in locale", command: "mosh-server new -l 'LANG=a\u0085b'", err: "control character"},
		{name: "invalid UTF-8 in locale", command: "mosh-server new -l 'LANG=a\xffb'", err: "valid UTF-8"},
		{name: "unclosed quote", command: "mosh-server 'new", err: "unclosed single quote"},
		{name: "shell after the server", command: "mosh-server; true 'new'", err: "the shell character ';'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := Parse(tc.command)
			if tc.err != "" {
				var u errUnsupported
				if err == nil || !strings.Contains(err.Error(), tc.err) || !errors.As(err, &u) {
					t.Fatalf("Parse() error = %v, want one with %q", err, tc.err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Parse() = %#v, %v; want %#v", got, err, tc.want)
			}
		})
	}
}

func TestSplit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   string
		want []string
		err  string
	}{
		{in: `a  'b c'	"d\$e\\f\g"`, want: []string{"a", "b c", `d$e\f\g`}},
		{in: `''`, want: []string{""}},
		{in: `"a`, err: "unclosed double"},
		{in: `"$a"`, err: "expansion"},
		{in: `a\`, err: "trailing backslash"},
		{in: `a|b`, err: "shell character"},
		{in: "a\nb", err: "shell character"},
	} {
		got, err := split(tc.in)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("split(%q) error = %v, want %q", tc.in, err, tc.err)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("split(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
}

func TestQuoteRoundTrip(t *testing.T) {
	t.Parallel()
	words := []string{"a b", "it's", `$HOME`, "", "x;y"}
	got, err := split(quote(words))
	if err != nil || !reflect.DeepEqual(got, words) {
		t.Fatalf("split(quote()) = %q, %v; want %q", got, err, words)
	}
}

func TestCut(t *testing.T) {
	t.Parallel()
	if got := cut("abcdef", 3); got != "abc..." {
		t.Fatalf("cut() = %q", got)
	}
	if got := cut("ab", 3); got != "ab" {
		t.Fatalf("cut() = %q", got)
	}
}
