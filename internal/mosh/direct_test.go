package mosh

import (
	"strings"
	"testing"
)

func TestParseDirect(t *testing.T) {
	t.Parallel()
	if r, err := ParseDirect("mosh-server new -c 256 -- htop"); err != nil || r.Colors != 256 || r.Command != "'htop'" {
		t.Fatalf("ParseDirect = %+v, %v", r, err)
	}
	for _, c := range []string{"mosh-server new -x", "mosh-server old", "mosh-server new $(id)"} {
		_, err := ParseDirect(c)
		if err == nil || strings.Contains(err.Error(), "gateway") || !strings.Contains(err.Error(), "Tidepool") {
			t.Errorf("ParseDirect(%q) = %v, want a message naming Tidepool and not the gateway", c, err)
		}
	}
	line := RemoteIPCommand + "mosh-server 'new' '-c' '8'"
	if !Match(line) {
		t.Fatal("Match doesn't take the remote IP form")
	}
	rest, ok := CutRemoteIP(line)
	if !ok || rest != "mosh-server 'new' '-c' '8'" {
		t.Fatalf("CutRemoteIP = %q, %v", rest, ok)
	}
	if _, ok := CutRemoteIP("mosh-server new"); ok {
		t.Fatal("CutRemoteIP took a plain command line")
	}
	if _, err := Parse(line); err == nil || !strings.Contains(err.Error(), "experimental-remote-ip") {
		t.Fatalf("Parse(remote ip) = %v", err)
	}
}
