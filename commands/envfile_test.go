package commands

import (
	"maps"
	"strings"
	"testing"
)

func TestParseEnvFile(t *testing.T) {
	t.Parallel()
	pem := "-----BEGIN KEY-----\nAAAA\nBBBB\n-----END KEY-----"
	in := "# credentials\n" +
		"  PLAIN = value with spaces  \n" +
		"export EXPORTED=1\n" +
		"EMPTY=\n" +
		"HASH=a#b\n" +
		"\r\n" +
		"PEM=\"" + pem + "\"  # the key\n" +
		"ESCAPED=\"a\\nb\\tc\\\"d\\\\e\\$f\"\n" +
		"SINGLE='it is $HOME\\n\n  as typed'\n" +
		"LAST=\"end\""
	got, err := parseEnvFile(in)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"PLAIN": "value with spaces", "EXPORTED": "1", "EMPTY": "", "HASH": "a#b", "PEM": pem,
		"ESCAPED": "a\nb\tc\"d\\e\\$f", "SINGLE": "it is $HOME\\n\n  as typed", "LAST": "end"}
	if !maps.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	for bad, msg := range map[string]string{
		"NOEQUALS\n":                "line 1 isn't NAME=value",
		"A=1\n=2\n":                 "line 2 isn't NAME=value",
		"A B=1\n":                   "line 1 isn't NAME=value",
		"A=\"open\nstill open\n":    "line 1: the value's \" quote isn't closed",
		"A=1\nB='x\ny' trailing\n":  "line 3: only a # comment can follow",
		"A=\"x\"y\n":                "line 1: only a # comment can follow",
		"A=1\n\nB=\"x\n\ny\nz\"!\n": "line 6: only a # comment",
	} {
		if _, err := parseEnvFile(bad); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%q: %v, want %q", bad, err, msg)
		}
	}
}
