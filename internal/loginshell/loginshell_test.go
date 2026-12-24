package loginshell

import (
	"slices"
	"testing"
)

func TestNames(t *testing.T) {
	t.Parallel()
	if got := Names(); !slices.Equal(got, []string{"bash", "zsh", "fish"}) {
		t.Fatalf("Names() = %v", got)
	}
}

func TestLookup(t *testing.T) {
	t.Parallel()
	s, ok := Lookup("zsh")
	if !ok || s.Package != "zsh" || s.Paths[0] != "/bin/zsh" {
		t.Fatalf("Lookup(zsh) = %+v, %v", s, ok)
	}
	s.Paths[0] = "/tmp/x"
	if again, _ := Lookup("zsh"); again.Paths[0] != "/bin/zsh" {
		t.Fatal("Lookup shares its paths")
	}
	for _, name := range []string{"", "/bin/zsh", "tcsh"} {
		if _, ok := Lookup(name); ok {
			t.Fatalf("Lookup(%q) found a shell", name)
		}
	}
}

func TestOffered(t *testing.T) {
	t.Parallel()
	allowed := []string{"bash", "zsh"}
	for name, want := range map[string]bool{"": true, "bash": true, "zsh": true, "fish": false, "tcsh": false, "/bin/sh": false} {
		if got := Offered(name, allowed); got != want {
			t.Errorf("Offered(%q) = %v, want %v", name, got, want)
		}
	}
	if Offered("tcsh", []string{"tcsh"}) {
		t.Error("a name outside the catalog is offered")
	}
}
