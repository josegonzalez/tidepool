package ui

import "github.com/josegonzalez/tidepool/internal/config"

// testConfig is the default configuration with the providers the tests'
// templates name.
func testConfig() *config.Config {
	c := config.Default()
	c.Providers = config.Providers{
		{Name: "docker", Type: config.ProviderTypeScript, Script: config.ProviderScript{Path: "/docker.sh"}},
		{Name: "podman", Type: config.ProviderTypeScript, Script: config.ProviderScript{Path: "/podman.sh"}},
	}
	return c
}
