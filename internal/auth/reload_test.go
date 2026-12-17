package auth

import (
	"context"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

func TestConfigReloadEndsChangedAccess(t *testing.T) {
	t.Parallel()
	declared := config.PermissionSets{
		{Name: "Agents", Permissions: permissions.Permissions{AgentForwarding: true}},
		{Name: "steady", Permissions: permissions.Permissions{HostShell: true}},
	}
	e := newEnv(t, func(c *config.Config) {
		proxyConfig(c)
		c.PermissionSets = declared
	})
	ctx := context.Background()
	agentUser, au := e.signedIn("vera", RoleDeveloper)
	steadyUser, su := e.signedIn("otto", RoleDeveloper)
	viewerUser, vu := e.signedIn("vic", RoleDeveloper)
	for user, set := range map[string]string{au.ID: "config:agents", su.ID: "config:steady", vu.ID: "ps-viewer"} {
		if err := e.svc.SetAssigned(ctx, SubjectUser, user, set, true); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("platform"), ProxyGroup: ptr("platform")}); err != nil {
		t.Fatal(err)
	}
	p := e.proxyBrowser("carol")
	p.header.Set("X-Forwarded-Groups", "platform")
	p.me()

	agentDone, steadyDone, viewerDone, proxyDone := e.openStream(agentUser), e.openStream(steadyUser), e.openStream(viewerUser), e.openStream(p)
	// A declared set changes, and a new one hides the viewer seed.
	old := *e.cfg
	next := old
	next.PermissionSets = config.PermissionSets{
		{Name: "agents", Permissions: permissions.Permissions{PortForwarding: true}},
		declared[1],
		{Name: "viewer"},
	}
	e.svc.ConfigReloaded(ctx, &old, &next)
	<-agentDone
	<-viewerDone
	select {
	case <-steadyDone:
		t.Error("an unchanged set's user lost their stream")
	case <-proxyDone:
		t.Error("a proxy member lost their stream without a header change")
	default:
	}
	// Unsetting the groups header ends the proxy members' streams.
	unset := next
	unset.Auth.Proxy.GroupsHeader = ""
	e.svc.ConfigReloaded(ctx, &next, &unset)
	<-proxyDone

	// Reading fails: logged.
	e.breakTable("group_members")
	e.svc.ConfigReloaded(ctx, &unset, &old)
	e.breakTable("permission_sets")
	e.svc.ConfigReloaded(ctx, &old, &config.Config{})
	if !strings.Contains(e.logs.String(), "after a reload") {
		t.Error("read errors weren't logged")
	}
}
