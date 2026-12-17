package buildinfo

import (
	"runtime/debug"
	"testing"
)

func TestVersion(t *testing.T) {
	t.Parallel()
	withMain := func(v string) func() (*debug.BuildInfo, bool) {
		return func() (*debug.BuildInfo, bool) {
			return &debug.BuildInfo{Main: debug.Module{Version: v}}, true
		}
	}
	missing := func() (*debug.BuildInfo, bool) { return nil, false }

	tests := []struct {
		name string
		v    string
		read func() (*debug.BuildInfo, bool)
		want string
	}{
		{"ldflags win", "1.2.3", withMain("v9.9.9"), "1.2.3"},
		{"module version", "", withMain("v1.4.0"), "v1.4.0"},
		{"devel build", "", withMain("(devel)"), "dev"},
		{"empty module version", "", withMain(""), "dev"},
		{"no build info", "", missing, "dev"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := version(tt.v, tt.read); got != tt.want {
				t.Fatalf("version(%q) = %q, want %q", tt.v, got, tt.want)
			}
		})
	}
}

func TestVersionUsesBuildInfo(t *testing.T) {
	t.Parallel()
	if got := Version("1.0.0"); got != "1.0.0" {
		t.Fatalf("Version(1.0.0) = %q", got)
	}
	// Test binaries carry build info, so this only checks something is
	// reported.
	if got := Version(""); got == "" {
		t.Fatal("Version(\"\") is empty")
	}
}
