package auth

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// Server sharing (PRD §7.17.1): a server's owner grants a permission
// set on it to a user or a group. The servers themselves are
// internal/vms's; this file holds who was granted what, and works out
// what a user may do on a server shared with them.

// MaxServerGrants is the most grants a server has.
const MaxServerGrants = 50

var (
	// ErrGrantLimit means the server already has MaxServerGrants grants.
	ErrGrantLimit = errors.New("auth: the server has the most grants it can have")
	// ErrNotGrantable means the granter's permission sets don't let them
	// grant the set.
	ErrNotGrantable = errors.New("auth: the permission set isn't one you may grant")
	// ErrGrantOwner means the grant names the server's owner.
	ErrGrantOwner = errors.New("auth: the server's owner needs no grant")
	// ErrGrantDisabled means the grant names a disabled user.
	ErrGrantDisabled = errors.New("auth: the user is disabled")
)

// A user shares and unshares at most GrantChangeLimit times in
// GrantChangeWindow, over every server: each change ends streams and
// has every connection of the users it reaches checked again.
const (
	GrantChangeLimit  = 30
	GrantChangeWindow = time.Minute
)

// ErrGrantRate means the user shared and unshared too often.
var ErrGrantRate = errors.New("auth: too many sharing changes; try again in a minute")

// grantRate holds when each user last shared or unshared.
type grantRate struct {
	mu   sync.Mutex
	last map[string][]time.Time
}

// AllowGrantChange counts a share or an unshare by the user, and
// reports whether they may make it: ErrGrantRate past GrantChangeLimit
// in GrantChangeWindow.
func (s *Service) AllowGrantChange(userID string) error {
	now := s.clock.Now()
	r := &s.grantRate
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.last == nil {
		r.last = map[string][]time.Time{}
	}
	for id, at := range r.last {
		at = slices.DeleteFunc(at, func(t time.Time) bool { return now.Sub(t) >= GrantChangeWindow })
		if len(at) == 0 {
			delete(r.last, id)
		} else {
			r.last[id] = at
		}
	}
	if len(r.last[userID]) >= GrantChangeLimit {
		return ErrGrantRate
	}
	r.last[userID] = append(r.last[userID], now)
	return nil
}

// Grant is a permission set granted on a server to a user or a group.
type Grant struct {
	VMID string
	// Kind is SubjectUser or SubjectGroup.
	Kind      string
	SubjectID string
	// Subject is the user's username or the group's name.
	Subject string
	SetID   string
	// SetName is the set's name, or "" when the set is gone (a set the
	// configuration file no longer declares), and the grant gives
	// nothing.
	SetName string
	// Server are the set's server actions.
	Server      []string
	GrantedBy   string
	GrantedName string
	CreatedAt   time.Time
}

// ServerAccess is what a user may do on a server that isn't theirs.
type ServerAccess struct {
	// Shared reports whether a grant on the server reaches the user,
	// directly or through a group: they see the server.
	Shared bool
	// Sets are the names of the granted sets that reach the user.
	Sets []string
	// Permissions are the user's permissions there: of each granted
	// set, its server actions, recording levels and port forwarding,
	// and nothing of the sets assigned to the user. On a server that
	// isn't shared with them they are the user's own.
	Permissions permissions.Permissions
}

// Can reports whether the server is shared with the user and they may
// take the server action there.
func (a ServerAccess) Can(action string) bool { return a.Shared && a.Permissions.CanServer(action) }

// Actions are the server actions the user may take there, none on a
// server that isn't shared with them.
func (a ServerAccess) Actions() []string {
	if !a.Shared {
		return nil
	}
	return a.Permissions.Server
}

// grantedDoc is what a granted set gives on its server: its server
// actions, recording levels and port forwarding, and nothing else of
// it.
func grantedDoc(p permissions.Permissions) permissions.Permissions {
	return permissions.Permissions{Server: p.Server, Recordings: p.Recordings, PortForwarding: p.PortForwarding}
}

// liveGrant limits the vm_grants alias g to servers that aren't
// terminated.
const liveGrant = ` AND EXISTS (SELECT 1 FROM vms v WHERE v.id = g.vm_id AND v.state != 'terminated')`

// reaches is an SQL condition on the vm_grants alias g for the grants
// that reach a user, directly or through a group; its arguments are the
// user's id twice and proxyMembersActive.
const reaches = `((g.subject_kind = 'user' AND g.subject_id = ?) OR (g.subject_kind = 'group' AND g.subject_id IN
	(SELECT m.group_id FROM group_members m WHERE m.user_id = ?` + activeMember + `)))`

// sharedSets returns the ids of the sets granted to the user, by
// server: on the server with the id, or on every server when vmID is
// empty. Their own servers aren't shared with them, whatever a group of
// theirs is granted, and nothing is shared with a disabled user.
func (s *Service) sharedSets(ctx context.Context, q querier, userID, vmID string) (map[string][]string, error) {
	query := `SELECT g.vm_id, g.permission_set_id FROM vm_grants g WHERE ` + reaches + liveGrant +
		` AND NOT EXISTS (SELECT 1 FROM vms o WHERE o.id = g.vm_id AND o.owner_id = ?)
		AND EXISTS (SELECT 1 FROM users du WHERE du.id = ? AND du.disabled_at IS NULL)`
	args := []any{userID, userID, s.proxyMembersActive(), userID, userID}
	if vmID != "" {
		query, args = query+` AND g.vm_id = ?`, append(args, vmID)
	}
	rows, err := q.QueryContext(ctx, query+` ORDER BY g.vm_id, g.permission_set_id`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]string{}
	for rows.Next() {
		var vm, set string
		if err := rows.Scan(&vm, &set); err != nil {
			return nil, err
		}
		out[vm] = append(out[vm], set)
	}
	return out, rows.Err()
}

// SharedServers returns what the user may do on each server shared with
// them, by server id. A grant of a set that no longer exists gives
// nothing, and a server with only such grants isn't listed.
func (s *Service) SharedServers(ctx context.Context, userID string) (map[string]ServerAccess, error) {
	return s.shared(ctx, userID, "")
}

// ServerAccess returns what the user may do on the server with the id
// when it is shared with them. For a server that isn't, Shared is false
// and Permissions are the user's own.
func (s *Service) ServerAccess(ctx context.Context, userID, vmID string) (ServerAccess, error) {
	if vmID == "" {
		return ServerAccess{}, ErrNotFound
	}
	m, err := s.shared(ctx, userID, vmID)
	if err != nil {
		return ServerAccess{}, err
	}
	if a, ok := m[vmID]; ok {
		return a, nil
	}
	own, err := s.Permissions(ctx, userID)
	return ServerAccess{Permissions: own}, err
}

// SharingFilter reports which of the servers with the ids may be shared
// now: those whose template doesn't turn sharing off (§7.17.1).
type SharingFilter func(ctx context.Context, vmIDs []string) (map[string]bool, error)

// SetSharingFilter sets the filter the grants are read through, before
// the service is used: a server it doesn't allow is shared with no one
// while it doesn't, whatever grants it has. Without one every server
// may be shared.
func (s *Service) SetSharingFilter(f SharingFilter) { s.sharingFilter = f }

// SharingChanged tells the service that which servers may be shared
// changed, as a template turning sharing off or on: the streams of
// every user a grant reaches end, and the OnAccessChanged functions
// hear of them, so what they have open is checked again. With template
// ids, only the grants on those templates' servers count.
func (s *Service) SharingChanged(ctx context.Context, templateIDs ...string) {
	where, args := "", []any{}
	if len(templateIDs) > 0 {
		where = ` AND g.vm_id IN (SELECT id FROM vms WHERE template_id IN (?` + strings.Repeat(", ?", len(templateIDs)-1) + `))`
		for range 2 {
			for _, id := range templateIDs {
				args = append(args, id)
			}
		}
	}
	users, err := queryStrings(ctx, s.st.ReadDB(), `SELECT g.subject_id FROM vm_grants g WHERE g.subject_kind = 'user'`+where+`
		UNION SELECT m.user_id FROM group_members m JOIN vm_grants g ON g.subject_kind = 'group' AND g.subject_id = m.group_id`+where, args...)
	if err != nil {
		s.logger.Error("auth: reading the users servers are shared with", slog.String("error", err.Error()))
		return
	}
	if len(users) > 0 {
		s.endUsersStreams(users)
	}
}

func (s *Service) shared(ctx context.Context, userID, vmID string) (map[string]ServerAccess, error) {
	q := s.st.ReadDB()
	sets, err := s.sharedSets(ctx, q, userID, vmID)
	if err != nil || len(sets) == 0 {
		return nil, err
	}
	if s.sharingFilter != nil {
		ids := make([]string, 0, len(sets))
		for id := range sets {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		ok, err := s.sharingFilter(ctx, ids)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			if !ok[id] {
				delete(sets, id)
			}
		}
		if len(sets) == 0 {
			return nil, nil
		}
	}
	idx, err := s.templateIndex(ctx)
	if err != nil {
		return nil, err
	}
	cache := map[string]*PermissionSet{}
	out := map[string]ServerAccess{}
	for vm, ids := range sets {
		a := ServerAccess{}
		// The user's own sets add nothing there (§7.17.1).
		var docs []permissions.Permissions
		for _, id := range ids {
			ps, ok := cache[id]
			if !ok {
				got, err := s.getPermSet(ctx, q, id)
				switch {
				case errors.Is(err, ErrNotFound):
				case err != nil:
					return nil, err
				default:
					ps = &got
				}
				cache[id] = ps
			}
			if ps == nil {
				continue
			}
			a.Shared = true
			a.Sets = append(a.Sets, ps.Name)
			docs = append(docs, grantedDoc(s.effective(idx, *ps)))
		}
		if !a.Shared {
			continue
		}
		a.Permissions = permissions.Union(docs...)
		out[vm] = a
	}
	return out, nil
}

// ListGrants returns the grants on the server: users and then groups,
// each ordered by name.
func (s *Service) ListGrants(ctx context.Context, vmID string) ([]Grant, error) {
	return s.listGrants(ctx, s.st.ReadDB(), vmID)
}

func (s *Service) listGrants(ctx context.Context, q querier, vmID string) ([]Grant, error) {
	rows, err := q.QueryContext(ctx, `SELECT g.subject_kind, g.subject_id, COALESCE(u.username, gr.name, ''), g.permission_set_id,
		g.granted_by, COALESCE(b.username, ''), g.created_at FROM vm_grants g
		LEFT JOIN users u ON g.subject_kind = 'user' AND u.id = g.subject_id
		LEFT JOIN groups gr ON g.subject_kind = 'group' AND gr.id = g.subject_id
		LEFT JOIN users b ON b.id = g.granted_by WHERE g.vm_id = ?`, vmID)
	if err != nil {
		return nil, err
	}
	out := []Grant{}
	for rows.Next() {
		g := Grant{VMID: vmID}
		if err := rows.Scan(&g.Kind, &g.SubjectID, &g.Subject, &g.SetID, &g.GrantedBy, &g.GrantedName, &g.CreatedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, g)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for i := range out {
		ps, err := s.getPermSet(ctx, q, out[i].SetID)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out[i].SetName, out[i].Server = ps.Name, s.effective(templateIndex{}, ps).Server
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind == SubjectUser
		}
		return strings.ToLower(out[i].Subject) < strings.ToLower(out[j].Subject)
	})
	return out, nil
}

// GrantRequest is a grant to make on a server.
type GrantRequest struct {
	// Server is the server, as an audit target, and OwnerID its owner.
	Server  audit.Target
	OwnerID string
	// Kind is SubjectUser or SubjectGroup, and Subject the user's id or
	// username, or the group's id or name.
	Kind    string
	Subject string
	// Set is the permission set's id or name.
	Set string
	// GranterID is who grants it; Any lets them grant any set, as an
	// admin may, where others may grant only the sets their own
	// permission sets list as grantable.
	GranterID string
	Any       bool
}

// findSubject returns the user or group a grant names, by id or name.
func (s *Service) findSubject(ctx context.Context, q querier, kind, ref string) (id, name string, u User, err error) {
	switch kind {
	case SubjectUser:
		if u, err = getUser(ctx, q, ref); errors.Is(err, ErrNotFound) {
			u, err = getUserByName(ctx, q, ref)
		}
		return u.ID, u.Username, u, err
	case SubjectGroup:
		g, err := s.getGroup(ctx, q, ref)
		if errors.Is(err, ErrNotFound) {
			var gid string
			switch err = q.QueryRowContext(ctx, `SELECT id FROM groups WHERE name = ? COLLATE NOCASE`, ref).Scan(&gid); {
			case errors.Is(err, sql.ErrNoRows):
				return "", "", User{}, ErrNotFound
			case err != nil:
				return "", "", User{}, err
			}
			g, err = s.getGroup(ctx, q, gid)
		}
		return g.ID, g.Name, User{}, err
	}
	return "", "", User{}, ErrNotFound
}

// findSet returns the permission set with the id or, without regard to
// case, the name: the configuration file's when it declares the name.
func (s *Service) findSet(ctx context.Context, q querier, ref string) (PermissionSet, error) {
	ps, err := s.getPermSet(ctx, q, ref)
	if !errors.Is(err, ErrNotFound) {
		return ps, err
	}
	if c, ok := s.cfg().PermissionSets.Find(ref); ok {
		return fromConfig(c), nil
	}
	ps, err = scanPermSet(q.QueryRowContext(ctx, `SELECT `+permSetColumns+` FROM permission_sets WHERE name = ? COLLATE NOCASE`, ref))
	if err != nil {
		return PermissionSet{}, err
	}
	return s.withConfig(ps), nil
}

// grantUsers returns the users a grant's subject stands for.
func grantUsers(ctx context.Context, q querier, kind, id string) ([]string, error) {
	if kind == SubjectUser {
		return []string{id}, nil
	}
	return queryStrings(ctx, q, `SELECT user_id FROM group_members WHERE group_id = ?`, id)
}

// SetGrant shares a server with a user or a group under a permission
// set, replacing the subject's grant there when it has one. The streams
// of the users it reaches end, and the OnAccessChanged functions hear
// of them.
func (s *Service) SetGrant(ctx context.Context, r GrantRequest) (Grant, error) {
	var affected []string
	var out Grant
	var subjectID string
	var granterPerms permissions.Permissions
	if !r.Any {
		var err error
		if granterPerms, err = s.Permissions(ctx, r.GranterID); err != nil {
			return Grant{}, err
		}
	}
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		id, name, u, err := s.findSubject(ctx, tx, r.Kind, r.Subject)
		if err != nil {
			return err
		}
		subjectID = id
		switch {
		case r.Kind == SubjectUser && id == r.OwnerID:
			return ErrGrantOwner
		case r.Kind == SubjectUser && !u.DisabledAt.IsZero():
			return ErrGrantDisabled
		}
		ps, err := s.findSet(ctx, tx, r.Set)
		if err != nil {
			return err
		}
		if ps.HiddenByConfig {
			return ErrConfigManaged
		}
		if !r.Any && !granterPerms.CanGrant(ps.Name) {
			return ErrNotGrantable
		}
		// Terminated servers' grants go here, as their previews do.
		if _, err := tx.ExecContext(ctx, `DELETE FROM vm_grants WHERE vm_id IN (SELECT id FROM vms WHERE state = 'terminated')`); err != nil {
			return err
		}
		var before string
		switch err := tx.QueryRowContext(ctx, `SELECT permission_set_id FROM vm_grants WHERE vm_id = ? AND subject_kind = ?
			AND subject_id = ?`, r.Server.ID, r.Kind, id).Scan(&before); {
		case errors.Is(err, sql.ErrNoRows):
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM vm_grants WHERE vm_id = ?`, r.Server.ID).Scan(&n); err != nil {
				return err
			}
			if n >= MaxServerGrants {
				return ErrGrantLimit
			}
		case err != nil:
			return err
		case before == ps.ID:
			return errUnchanged
		}
		now := s.clock.Now().UTC()
		if _, err := tx.ExecContext(ctx, `INSERT INTO vm_grants (vm_id, subject_kind, subject_id, permission_set_id, granted_by, created_at)
			VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (vm_id, subject_kind, subject_id) DO UPDATE SET
			permission_set_id = excluded.permission_set_id, granted_by = excluded.granted_by, created_at = excluded.created_at`,
			r.Server.ID, r.Kind, id, ps.ID, r.GranterID, now); err != nil {
			return err
		}
		if affected, err = grantUsers(ctx, tx, r.Kind, id); err != nil {
			return err
		}
		out = Grant{VMID: r.Server.ID, Kind: r.Kind, SubjectID: id, Subject: name, SetID: ps.ID, SetName: ps.Name,
			Server: s.effective(templateIndex{}, ps).Server, GrantedBy: r.GranterID, CreatedAt: now}
		details := map[string]any{"subject_kind": r.Kind, "subject_id": id, "subject": name,
			"permission_set_id": ps.ID, "permission_set": ps.Name}
		if before != "" {
			details["replaced_permission_set_id"] = before
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "vm.share", Target: r.Server, Details: details})
	})
	if errors.Is(err, errUnchanged) {
		audit.Skip(ctx)
		grants, err := s.ListGrants(ctx, r.Server.ID)
		for _, g := range grants {
			if g.Kind == r.Kind && g.SubjectID == subjectID {
				return g, err
			}
		}
		return Grant{}, err
	}
	if err != nil {
		return Grant{}, err
	}
	if u, err := s.GetUser(ctx, r.GranterID); err == nil {
		out.GrantedName = u.Username
	}
	s.endUsersStreams(affected)
	return out, nil
}

// GrantSubject returns the id of the user or group a grant names by id
// or by name, as SetGrant and RemoveGrant read it: the id's when the
// name is also another's id. ErrNotFound when there is none.
func (s *Service) GrantSubject(ctx context.Context, kind, ref string) (string, error) {
	id, _, _, err := s.findSubject(ctx, s.st.ReadDB(), kind, ref)
	return id, err
}

// RemoveGrant takes a subject's grant on a server away: ErrNotFound when
// it has none. The streams of the users it reached end, and the
// OnAccessChanged functions hear of them.
func (s *Service) RemoveGrant(ctx context.Context, server audit.Target, kind, subject string) error {
	var affected []string
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		// A grant of a user or group that is gone is named by its id.
		id, name := subject, subject
		if sid, sname, _, err := s.findSubject(ctx, tx, kind, subject); err == nil {
			id, name = sid, sname
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		var set string
		switch err := tx.QueryRowContext(ctx, `DELETE FROM vm_grants WHERE vm_id = ? AND subject_kind = ? AND subject_id = ?
			RETURNING permission_set_id`, server.ID, kind, id).Scan(&set); {
		case errors.Is(err, sql.ErrNoRows):
			return ErrNotFound
		case err != nil:
			return err
		}
		var err error
		if affected, err = grantUsers(ctx, tx, kind, id); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "vm.unshare", Target: server,
			Details: map[string]any{"subject_kind": kind, "subject_id": id, "subject": name, "permission_set_id": set}})
	})
	if err == nil {
		s.endUsersStreams(affected)
	}
	return err
}

// grantSetUsers returns the users the grants of a set reach.
func grantSetUsers(ctx context.Context, q querier, setID string) ([]string, error) {
	return queryStrings(ctx, q, `SELECT g.subject_id FROM vm_grants g WHERE g.subject_kind = 'user' AND g.permission_set_id = ?
		UNION SELECT m.user_id FROM group_members m JOIN vm_grants g
		ON g.subject_kind = 'group' AND g.subject_id = m.group_id WHERE g.permission_set_id = ?`, setID, setID)
}

// Guest is the account the agent made on a server for a user it is
// shared with.
type Guest struct {
	VMID   string
	UserID string
	Login  string
	UID    int
	// GID is the user's gid, the account's group there.
	GID int
	// Sudo is set for an account that has sudo, which only one on a
	// registered host may (§7.35.3).
	Sudo bool
	// Asked is set while it isn't known whether a registered host's agent,
	// asked for the account, made it (hosts.Account).
	Asked bool
	// RevokedAt is when the user lost connect there, zero while they
	// have it.
	RevokedAt time.Time
}

// RecordGuest records that the server has an account for the user, and
// that it isn't revoked.
func (s *Service) RecordGuest(ctx context.Context, g Guest) error {
	_, err := s.st.DB().ExecContext(ctx, `INSERT INTO vm_guests (vm_id, user_id, login, uid, created_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (vm_id, user_id) DO UPDATE SET login = excluded.login, uid = excluded.uid, revoked_at = NULL`,
		g.VMID, g.UserID, g.Login, g.UID, s.clock.Now().UTC())
	return err
}

// Guests returns the guest accounts of a user (vmID empty) or of a
// server (userID empty); with revoked, only the revoked ones.
func (s *Service) Guests(ctx context.Context, vmID, userID string, revoked bool) ([]Guest, error) {
	query, args := `SELECT g.vm_id, g.user_id, g.login, g.uid, COALESCE(u.gid, g.uid), g.revoked_at FROM vm_guests g
		LEFT JOIN users u ON u.id = g.user_id WHERE 1 = 1`, []any{}
	if vmID != "" {
		query, args = query+` AND g.vm_id = ?`, append(args, vmID)
	}
	if userID != "" {
		query, args = query+` AND g.user_id = ?`, append(args, userID)
	}
	if revoked {
		query += ` AND g.revoked_at IS NOT NULL`
	}
	rows, err := s.st.ReadDB().QueryContext(ctx, query+` ORDER BY g.vm_id, g.user_id`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Guest
	for rows.Next() {
		var g Guest
		var at sql.NullTime
		if err := rows.Scan(&g.VMID, &g.UserID, &g.Login, &g.UID, &g.GID, &at); err != nil {
			return nil, err
		}
		g.RevokedAt = at.Time
		out = append(out, g)
	}
	return out, rows.Err()
}

// RevokeGuest marks the user's account on the server as revoked, until
// the agent has ended it (ForgetGuest).
func (s *Service) RevokeGuest(ctx context.Context, vmID, userID string) error {
	_, err := s.st.DB().ExecContext(ctx, `UPDATE vm_guests SET revoked_at = ? WHERE vm_id = ? AND user_id = ? AND revoked_at IS NULL`,
		s.clock.Now().UTC(), vmID, userID)
	return err
}

// ForgetGuest forgets a revoked account the agent has ended.
func (s *Service) ForgetGuest(ctx context.Context, vmID, userID string) error {
	_, err := s.st.DB().ExecContext(ctx, `DELETE FROM vm_guests WHERE vm_id = ? AND user_id = ? AND revoked_at IS NOT NULL`, vmID, userID)
	return err
}

// ForgetTerminated deletes the grants and the guest accounts of the
// servers that are terminated or gone: they give nothing, and no agent
// is left to end the accounts.
func (s *Service) ForgetTerminated(ctx context.Context) error {
	const gone = ` WHERE vm_id NOT IN (SELECT id FROM vms WHERE state != 'terminated')`
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM vm_grants`+gone); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM vm_guests`+gone)
		return err
	})
}
