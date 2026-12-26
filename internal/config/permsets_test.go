package config

import (
	"errors"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/permissions"
)

func TestPermissionSetsFromFile(t *testing.T) {
	t.Parallel()
	p := writeConfig(t, `
permission_sets:
  - name: operators
    description: Fleet operators
    permissions:
      templates: ["*"]
      server: [connect, stop]
      recordings: { watch: all }
      host_logins:
        - labels: { env: prod }
          logins: [deploy, "@self"]
          sudo: true
      break_glass: true
`)
	c, err := LoadWith(p, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	s, ok := c.PermissionSets.Find("OPERATORS")
	if !ok {
		t.Fatal("operators not found")
	}
	if s.Description != "Fleet operators" || !s.Permissions.CanUseTemplate("go") || !s.Permissions.CanServer("stop") ||
		s.Permissions.Recordings.Watch != permissions.RecordingsAll || !s.Permissions.BreakGlass {
		t.Errorf("set = %+v", s)
	}
	if logins, self, sudo := s.Permissions.LoginsOn(map[string]string{"env": "prod"}); strings.Join(logins, " ") != "deploy" || !self || !sudo {
		t.Error("host login not granted")
	}
	if _, ok := c.PermissionSets.Find("nobody"); ok {
		t.Error("found a set that isn't declared")
	}
}

func TestPermissionSetsFromEnv(t *testing.T) {
	t.Parallel()
	c, err := LoadWith(emptyConfig(t), envMap(map[string]string{
		"TIDEPOOL_PERMISSION_SETS": `[{"name":"viewers","permissions":{"server":["view_sessions"]}}]`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.PermissionSets) != 1 || c.PermissionSets[0].Name != "viewers" || !c.PermissionSets[0].Permissions.CanServer("view_sessions") {
		t.Errorf("sets = %+v", c.PermissionSets)
	}
	_, err = LoadWith(emptyConfig(t), envMap(map[string]string{"TIDEPOOL_PERMISSION_SETS": `[{"name":"x","bogus":1}]`}))
	if err == nil || !strings.Contains(err.Error(), "TIDEPOOL_PERMISSION_SETS") {
		t.Errorf("unknown field: err = %v", err)
	}
}

func TestPermissionSetsValidation(t *testing.T) {
	t.Parallel()
	p := writeConfig(t, `
permission_sets:
  - name: " bad"
  - name: dup
  - name: DUP
    description: `+strings.Repeat("x", 257)+`
  - name: wrong
    permissions:
      server: [fly]
  - name: accents
    description: `+strings.Repeat("é", 256)+`
`)
	_, err := LoadWith(p, noEnv)
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("err = %v", err)
	}
	text := err.Error()
	for _, want := range []string{"permission_sets[0].name", "permission_sets[2].name", "permission_sets[2].description",
		"permission_sets[3].permissions"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %s in %s", want, text)
		}
	}
	// 256 characters are allowed, however many bytes they take.
	if strings.Contains(text, "permission_sets[4]") {
		t.Errorf("a 256-character description was refused: %s", text)
	}
}
