package config

import (
	"slices"
	"testing"

	"github.com/josegonzalez/tidepool/internal/homeseed"
)

func TestWithHomeFiles(t *testing.T) {
	t.Parallel()
	base, err := SpecFromMap(map[string]any{"provider": "docker", "home_files": []any{map[string]any{"path": "old"}}})
	if err != nil {
		t.Fatal(err)
	}
	files := []homeseed.File{{Path: ".bashrc", Mode: "0600", Content: "x"}, {Path: ".empty"}}
	spec := base.WithHomeFiles(files)
	c := Default()
	c.finish()
	set, problems := c.ResolveTemplate(spec)
	if problems != nil || !slices.Equal(set.HomeFiles, files) || set.Provider != "docker" {
		t.Errorf("settings = %+v, %v", set.HomeFiles, problems)
	}
	// None leaves the field out, to inherit nothing.
	if keys := base.WithHomeFiles(nil).Keys(); slices.Contains(keys, "home_files") || !slices.Contains(keys, "provider") {
		t.Errorf("keys = %v", keys)
	}
}
