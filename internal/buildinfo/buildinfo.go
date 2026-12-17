// Package buildinfo works out the version tidepool reports.
package buildinfo

import "runtime/debug"

// Version returns v when the build set it with -ldflags. Otherwise it
// returns the main module's version from the binary's build info, which
// `go install` and `go build` in a git checkout record, and "dev" when
// there is none.
func Version(v string) string {
	return version(v, debug.ReadBuildInfo)
}

func version(v string, read func() (*debug.BuildInfo, bool)) string {
	if v != "" {
		return v
	}
	if info, ok := read(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}
