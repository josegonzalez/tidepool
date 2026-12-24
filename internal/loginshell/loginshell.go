// Package loginshell is the catalog of login shells a user may choose
// for their accounts on servers (§7.9.2). A choice is always one of
// these names, never a path: the agent looks for the shell only at the
// catalog's paths and installs it only by the catalog's package name.
package loginshell

import "slices"

// Shell is a login shell users may choose.
type Shell struct {
	// Name is how users and the plan name it.
	Name string
	// Paths are where the agent looks for it, in order.
	Paths []string
	// Package is the package that installs it, the same name with every
	// package manager the agent knows.
	Package string
}

// catalog is every shell, in the order the UI offers them.
var catalog = []Shell{
	{Name: "bash", Paths: []string{"/bin/bash", "/usr/bin/bash", "/usr/local/bin/bash"}, Package: "bash"},
	{Name: "zsh", Paths: []string{"/bin/zsh", "/usr/bin/zsh", "/usr/local/bin/zsh"}, Package: "zsh"},
	{Name: "fish", Paths: []string{"/usr/bin/fish", "/bin/fish", "/usr/local/bin/fish"}, Package: "fish"},
}

// Names are the catalog's names, in order.
func Names() []string {
	out := make([]string, len(catalog))
	for i, s := range catalog {
		out[i] = s.Name
	}
	return out
}

// Lookup returns the shell with the name.
func Lookup(name string) (Shell, bool) {
	i := slices.IndexFunc(catalog, func(s Shell) bool { return s.Name == name })
	if i < 0 {
		return Shell{}, false
	}
	s := catalog[i]
	s.Paths = slices.Clone(s.Paths)
	return s, true
}

// Offered reports whether a user may choose name: "" (the image's
// default) always, and otherwise a catalog name in allowed.
func Offered(name string, allowed []string) bool {
	if name == "" {
		return true
	}
	_, ok := Lookup(name)
	return ok && slices.Contains(allowed, name)
}
