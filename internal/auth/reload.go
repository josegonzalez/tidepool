package auth

import (
	"context"
	"log/slog"
	"strings"

	"github.com/josegonzalez/tidepool/internal/config"
)

// ConfigReloaded ends the event streams of the users whose access a
// configuration reload changed: those reached by a declared permission
// set that was added, removed or changed (and by the database set of the
// same name it hides or stops hiding), and, when auth.proxy.groups_header
// was set or unset, every user with a proxy membership (§7.26.4,
// §7.26.5). The new configuration is already in effect.
func (s *Service) ConfigReloaded(ctx context.Context, old, next *config.Config) {
	q := s.st.ReadDB()
	var users []string
	for _, name := range changedDeclaredSets(old.PermissionSets, next.PermissionSets) {
		ids := []string{configSetID(name)}
		if dbIDs, err := queryStrings(ctx, q, `SELECT id FROM permission_sets WHERE name = ?`, name); err == nil {
			ids = append(ids, dbIDs...)
		} else {
			s.logger.Error("auth: reading permission sets after a reload", slog.String("error", err.Error()))
		}
		for _, id := range ids {
			reached, err := setUsers(ctx, q, id)
			if err != nil {
				s.logger.Error("auth: reading permission set users after a reload", slog.String("error", err.Error()))
				continue
			}
			users = append(users, reached...)
		}
	}
	if (old.Auth.Proxy.GroupsHeader == "") != (next.Auth.Proxy.GroupsHeader == "") {
		proxied, err := queryStrings(ctx, q, `SELECT DISTINCT user_id FROM group_members WHERE source = ?`, MemberProxy)
		if err != nil {
			s.logger.Error("auth: reading proxy memberships after a reload", slog.String("error", err.Error()))
		}
		users = append(users, proxied...)
	}
	if len(users) > 0 {
		s.endUsersStreams(users)
	}
}

// changedDeclaredSets returns the names, in lower case, of the declared
// sets that differ between old and next.
func changedDeclaredSets(old, next config.PermissionSets) []string {
	view := func(sets config.PermissionSets) map[string]string {
		m := make(map[string]string, len(sets))
		for _, c := range sets {
			m[strings.ToLower(c.Name)] = c.Name + "\x00" + c.Description + "\x00" + c.Permissions.Encode()
		}
		return m
	}
	o, n := view(old), view(next)
	var out []string
	for name, v := range o {
		if n[name] != v {
			out = append(out, name)
		}
	}
	for name := range n {
		if _, ok := o[name]; !ok {
			out = append(out, name)
		}
	}
	return out
}
