package ui

import (
	"fmt"
	"testing"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

func TestProfileNames(t *testing.T) {
	t.Parallel()
	ps := auth.PermissionSet{Permissions: permissions.Permissions{EnrollHosts: []permissions.EnrollHosts{
		{Profiles: []string{"p1", "*", "gone"}, Labels: permissions.Labels{"env": "*"}}}},
		HostProfiles: []auth.TemplateRef{{ID: "p1", Name: "web"}, {ID: "*", Name: "*"}, {ID: "gone"}}}
	got := profileNames(ps)
	if fmt.Sprint(got.EnrollHosts) != "[{[web * gone] map[env:*]}]" || ps.Permissions.EnrollHosts[0].Profiles[0] != "p1" {
		t.Errorf("profileNames = %v, set = %v", got.EnrollHosts, ps.Permissions.EnrollHosts)
	}
}
