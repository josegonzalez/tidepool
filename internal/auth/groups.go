package auth

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// Membership sources: an admin added the user, or the auth proxy's groups
// header did (PRD §7.26.5).
const (
	MemberLocal = "local"
	MemberProxy = "proxy"
)

const maxProxyGroup = 256

// ErrProxyGroupTaken means another group is linked to the proxy group.
var ErrProxyGroupTaken = errors.New("auth: another group is linked to that proxy group")

// Group is a set of users that permission sets, quotas and server shares
// target.
type Group struct {
	ID          string
	Name        string
	Description string
	// ProxyGroup links the group to a name in the auth proxy's groups
	// header; empty when unlinked.
	ProxyGroup  string
	CreatedAt   time.Time
	MemberCount int
}

// GroupMember is a user in a group.
type GroupMember struct {
	UserID   string
	Username string
	// Source is MemberLocal or MemberProxy.
	Source  string
	AddedAt time.Time
}

func groupTarget(g Group) audit.Target { return audit.Target{Type: "group", ID: g.ID, Name: g.Name} }

func groupView(g Group) map[string]any {
	return map[string]any{"id": g.ID, "name": g.Name, "description": g.Description, "proxy_group": g.ProxyGroup}
}

// activeMember is an SQL condition on the group_members alias m that,
// given proxyMembersActive as its argument, leaves out proxy memberships
// while auth.proxy.groups_header is unset: the proxy no longer keeps
// them up to date, so they grant nothing and aren't listed (§7.26.5).
// The rows stay, and count again when the header is set.
const activeMember = ` AND (? OR m.source = 'local')`

// groupColumns are the columns scanGroup reads, counting the active
// members; the query's first argument is proxyMembersActive.
const groupColumns = `g.id, g.name, g.description, g.proxy_group, g.created_at,
	(SELECT COUNT(*) FROM group_members m WHERE m.group_id = g.id` + activeMember + `)`

// proxyMembersActive reports whether proxy memberships count.
func (s *Service) proxyMembersActive() bool { return s.cfg().Auth.Proxy.GroupsHeader != "" }

func scanGroup(sc scanner) (Group, error) {
	var g Group
	var desc, proxy sql.NullString
	err := sc.Scan(&g.ID, &g.Name, &desc, &proxy, &g.CreatedAt, &g.MemberCount)
	if errors.Is(err, sql.ErrNoRows) {
		return Group{}, ErrNotFound
	}
	if err != nil {
		return Group{}, err
	}
	g.Description, g.ProxyGroup = desc.String, proxy.String
	return g, nil
}

func (s *Service) getGroup(ctx context.Context, q querier, id string) (Group, error) {
	return scanGroup(q.QueryRowContext(ctx, `SELECT `+groupColumns+` FROM groups g WHERE g.id = ?`, s.proxyMembersActive(), id))
}

// ListGroups returns every group, ordered by name.
func (s *Service) ListGroups(ctx context.Context) ([]Group, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT `+groupColumns+` FROM groups g ORDER BY g.name`, s.proxyMembersActive())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Group{}
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// GroupDetail is a group with its members and permission sets.
type GroupDetail struct {
	Group
	Members []GroupMember
	Sets    []PermissionSet
}

// GetGroup returns the group with its members, ordered by username, and
// the permission sets assigned to it. Sets gone from the configuration
// file are skipped.
func (s *Service) GetGroup(ctx context.Context, id string) (GroupDetail, error) {
	q := s.st.ReadDB()
	g, err := s.getGroup(ctx, q, id)
	if err != nil {
		return GroupDetail{}, err
	}
	d := GroupDetail{Group: g, Members: []GroupMember{}, Sets: []PermissionSet{}}
	rows, err := q.QueryContext(ctx, `SELECT u.id, u.username, m.source, m.added_at FROM group_members m
		JOIN users u ON u.id = m.user_id WHERE m.group_id = ?`+activeMember+` ORDER BY u.username`, id, s.proxyMembersActive())
	if err != nil {
		return GroupDetail{}, err
	}
	for rows.Next() {
		var m GroupMember
		if err := rows.Scan(&m.UserID, &m.Username, &m.Source, &m.AddedAt); err != nil {
			_ = rows.Close()
			return GroupDetail{}, err
		}
		d.Members = append(d.Members, m)
	}
	if err := rows.Close(); err != nil {
		return GroupDetail{}, err
	}
	ids, err := queryStrings(ctx, q, `SELECT permission_set_id FROM subject_permission_sets WHERE subject_kind = 'group'
		AND subject_id = ? ORDER BY permission_set_id`, id)
	if err != nil {
		return GroupDetail{}, err
	}
	for _, sid := range ids {
		ps, err := s.getPermSet(ctx, q, sid)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return GroupDetail{}, err
		}
		d.Sets = append(d.Sets, ps)
	}
	return d, nil
}

// GroupInput is a new group, or a change to one where nil fields stay;
// an empty ProxyGroup unlinks it.
type GroupInput struct {
	Name        *string
	Description *string
	ProxyGroup  *string
}

func (in GroupInput) check() error {
	if in.Name != nil && !permissions.ValidSetName(*in.Name) {
		return &InputError{Field: "name", Msg: "must be 1-64 letters, digits, spaces and . _ -, starting with a letter or digit"}
	}
	if in.Description != nil && (utf8.RuneCountInString(*in.Description) > maxDescription || !utf8.ValidString(*in.Description)) {
		return &InputError{Field: "description", Msg: "must be at most 256 characters"}
	}
	if in.ProxyGroup != nil {
		v := *in.ProxyGroup
		if len(v) > maxProxyGroup || strings.TrimSpace(v) != v || strings.Contains(v, ",") ||
			strings.IndexFunc(v, unicode.IsControl) >= 0 || !utf8.ValidString(v) {
			return &InputError{Field: "proxy_group", Msg: "must be a group name the proxy sends: at most 256 characters, without commas or surrounding spaces"}
		}
	}
	return nil
}

func groupWriteErr(err error) error {
	if isUnique(err) {
		if strings.Contains(err.Error(), "proxy_group") {
			return ErrProxyGroupTaken
		}
		return ErrNameTaken
	}
	return err
}

// CreateGroup adds a group.
func (s *Service) CreateGroup(ctx context.Context, in GroupInput) (Group, error) {
	if in.Name == nil {
		return Group{}, &InputError{Field: "name", Msg: "is required"}
	}
	if err := in.check(); err != nil {
		return Group{}, err
	}
	g := Group{ID: newID(), Name: *in.Name, CreatedAt: s.clock.Now().UTC()}
	if in.Description != nil {
		g.Description = *in.Description
	}
	if in.ProxyGroup != nil {
		g.ProxyGroup = *in.ProxyGroup
	}
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO groups (id, name, description, proxy_group, created_at) VALUES (?, ?, ?, ?, ?)`,
			g.ID, g.Name, nullString(g.Description), nullString(g.ProxyGroup), g.CreatedAt)
		if err != nil {
			return groupWriteErr(err)
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "group.create", Target: groupTarget(g), After: groupView(g)})
	})
	return g, err
}

// UpdateGroup changes a group. Changing or removing its proxy link drops
// the members the proxy added; the next proxy sign-ins add them again
// under the new link.
func (s *Service) UpdateGroup(ctx context.Context, id string, in GroupInput) (Group, error) {
	if err := in.check(); err != nil {
		return Group{}, err
	}
	var g Group
	var dropped []string
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if g, err = s.getGroup(ctx, tx, id); err != nil {
			return err
		}
		before := groupView(g)
		if in.Name != nil {
			g.Name = *in.Name
		}
		if in.Description != nil {
			g.Description = *in.Description
		}
		relinked := in.ProxyGroup != nil && *in.ProxyGroup != g.ProxyGroup
		if in.ProxyGroup != nil {
			g.ProxyGroup = *in.ProxyGroup
		}
		after := groupView(g)
		if sameView(before, after) {
			return errUnchanged
		}
		if _, err := tx.ExecContext(ctx, `UPDATE groups SET name = ?, description = ?, proxy_group = ? WHERE id = ?`,
			g.Name, nullString(g.Description), nullString(g.ProxyGroup), g.ID); err != nil {
			return groupWriteErr(err)
		}
		var details map[string]any
		if relinked {
			if dropped, err = queryStrings(ctx, tx, `DELETE FROM group_members WHERE group_id = ? AND source = ? RETURNING user_id`,
				g.ID, MemberProxy); err != nil {
				return err
			}
			now, err := s.getGroup(ctx, tx, g.ID)
			if err != nil {
				return err
			}
			g.MemberCount = now.MemberCount
			details = map[string]any{"proxy_members_removed": len(dropped)}
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "group.update", Target: groupTarget(g), Before: before, After: after,
			Details: details})
	})
	if errors.Is(err, errUnchanged) {
		audit.Skip(ctx)
		return g, nil
	}
	if err == nil {
		s.endUsersStreams(dropped)
	}
	return g, err
}

// DeleteGroup deletes a group with its memberships, permission set
// assignments and quota settings, and ends its members' streams.
func (s *Service) DeleteGroup(ctx context.Context, id string) error {
	var members []string
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		g, err := s.getGroup(ctx, tx, id)
		if err != nil {
			return err
		}
		if members, err = queryStrings(ctx, tx, `DELETE FROM group_members WHERE group_id = ? RETURNING user_id`, g.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM subject_permission_sets WHERE subject_kind = 'group' AND subject_id = ?`, g.ID); err != nil {
			return err
		}
		// The servers shared with it (§7.17.1) no longer are.
		if _, err := tx.ExecContext(ctx, `DELETE FROM vm_grants WHERE subject_kind = 'group' AND subject_id = ?`, g.ID); err != nil {
			return err
		}
		// Its quota settings (§7.21.1) go with it.
		if _, err := tx.ExecContext(ctx, `DELETE FROM quotas WHERE subject_kind = 'group' AND subject_id = ?`, g.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM groups WHERE id = ?`, g.ID); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "group.delete", Target: groupTarget(g), Before: groupView(g),
			Details: map[string]any{"members": len(members)}})
	})
	if err == nil {
		s.endUsersStreams(members)
	}
	return err
}

// SetMember adds a user to a group as a local member, or removes them.
// Adding a member the proxy added makes the membership local, so the
// proxy no longer removes it. Removing a proxy member lasts until the
// proxy next sends the group. Adding twice changes nothing; removing a
// non-member answers ErrNotFound. The user's streams end.
func (s *Service) SetMember(ctx context.Context, groupID, userID string, member bool) error {
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		g, err := s.getGroup(ctx, tx, groupID)
		if err != nil {
			return err
		}
		u, err := getUser(ctx, tx, userID)
		if err != nil {
			return err
		}
		var source string
		err = tx.QueryRowContext(ctx, `SELECT source FROM group_members WHERE group_id = ? AND user_id = ?`, g.ID, u.ID).Scan(&source)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		exists := err == nil
		details := map[string]any{"user_id": u.ID, "user": u.Username}
		action := "group.member_add"
		switch {
		case member && source == MemberLocal:
			return errUnchanged
		case member && exists:
			details["was"] = source
			_, err = tx.ExecContext(ctx, `UPDATE group_members SET source = ? WHERE group_id = ? AND user_id = ?`, MemberLocal, g.ID, u.ID)
		case member:
			_, err = tx.ExecContext(ctx, `INSERT INTO group_members (group_id, user_id, source, added_at) VALUES (?, ?, ?, ?)`,
				g.ID, u.ID, MemberLocal, s.clock.Now().UTC())
		case !exists:
			return ErrNotFound
		default:
			action = "group.member_remove"
			details["source"] = source
			_, err = tx.ExecContext(ctx, `DELETE FROM group_members WHERE group_id = ? AND user_id = ?`, g.ID, u.ID)
		}
		if err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: action, Target: groupTarget(g), Details: details})
	})
	if errors.Is(err, errUnchanged) {
		audit.Skip(ctx)
		return nil
	}
	if err == nil {
		s.endUserStreams(userID)
	}
	return err
}

// syncProxyGroups keeps a proxy user's proxy memberships in step with the
// groups header (PRD §7.26.5): the user joins each group linked to a
// group the header names, and leaves each group they joined through the
// proxy whose link the header no longer names. Local memberships are
// left alone. A change is recorded with the user as the actor and ends
// their streams.
func (s *Service) syncProxyGroups(r *http.Request, u User, header []string) error {
	ctx := r.Context()
	type link struct{ id, name, proxy string }
	read := func(q querier) (map[string]link, map[string]string, error) {
		rows, err := q.QueryContext(ctx, `SELECT id, name, proxy_group FROM groups WHERE proxy_group IS NOT NULL`)
		if err != nil {
			return nil, nil, err
		}
		want := map[string]link{}
		for rows.Next() {
			var l link
			if err := rows.Scan(&l.id, &l.name, &l.proxy); err != nil {
				_ = rows.Close()
				return nil, nil, err
			}
			if slices.Contains(header, l.proxy) {
				want[l.id] = l
			}
		}
		if err := rows.Close(); err != nil {
			return nil, nil, err
		}
		rows, err = q.QueryContext(ctx, `SELECT m.group_id, m.source FROM group_members m WHERE m.user_id = ?`, u.ID)
		if err != nil {
			return nil, nil, err
		}
		defer func() { _ = rows.Close() }()
		have := map[string]string{}
		for rows.Next() {
			var id, src string
			if err := rows.Scan(&id, &src); err != nil {
				return nil, nil, err
			}
			have[id] = src
		}
		return want, have, rows.Err()
	}
	inSync := func(want map[string]link, have map[string]string) bool {
		for id := range want {
			if _, ok := have[id]; !ok {
				return false
			}
		}
		for id, src := range have {
			if _, ok := want[id]; src == MemberProxy && !ok {
				return false
			}
		}
		return true
	}
	want, have, err := read(s.st.ReadDB())
	if err != nil || inSync(want, have) {
		return err
	}
	// The entry is the account's own, not the request's.
	ctx = detached(ctx)
	changed := false
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		want, have, err := read(tx)
		if err != nil {
			return err
		}
		var added, removed []string
		for id, l := range want {
			if _, ok := have[id]; ok {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO group_members (group_id, user_id, source, added_at) VALUES (?, ?, ?, ?)`,
				id, u.ID, MemberProxy, s.clock.Now().UTC()); err != nil {
				return err
			}
			added = append(added, l.name)
		}
		for id, src := range have {
			if _, ok := want[id]; ok || src != MemberProxy {
				continue
			}
			var name string
			if err := tx.QueryRowContext(ctx, `DELETE FROM group_members WHERE group_id = ? AND user_id = ? RETURNING
				(SELECT name FROM groups WHERE id = group_id)`, id, u.ID).Scan(&name); err != nil {
				return err
			}
			removed = append(removed, name)
		}
		if len(added) == 0 && len(removed) == 0 {
			return nil
		}
		changed = true
		slices.Sort(added)
		slices.Sort(removed)
		actor := audit.Actor{Kind: audit.KindUser, ID: u.ID, Name: u.Username}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Actor: &actor, Action: "group.proxy_sync", Target: userTarget(u),
			Details: map[string]any{"added": added, "removed": removed}})
	})
	if err == nil && changed {
		s.logger.Info("auth: proxy groups changed a user's memberships", slog.String("user", u.Username))
		s.endUserStreams(u.ID)
	}
	return err
}
