package auth

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// Permission set sources: the database (the API and the CLI) or the
// configuration file, which wins over a database set of the same name and
// is read-only (PRD §7.25.1).
const (
	SourceDatabase = "database"
	SourceConfig   = "config"
)

// ConfigSetPrefix starts the id of a permission set declared in the
// configuration file; the rest is its name in lower case.
const ConfigSetPrefix = "config:"

// Subject kinds a permission set is assigned to.
const (
	SubjectUser  = "user"
	SubjectGroup = "group"
)

const maxDescription = 256

var (
	// ErrNameTaken means another group or permission set has the name, in
	// any case, in the database or the configuration file.
	ErrNameTaken = errors.New("auth: name taken")
	// ErrConfigManaged means the permission set is declared in the
	// configuration file, or hidden by one that is, and can't be changed
	// through the API.
	ErrConfigManaged = errors.New("auth: the permission set is managed in the configuration file")
)

// PermissionSet is a named permission document (PRD §7.26.4).
type PermissionSet struct {
	ID          string
	Name        string
	Description string
	Permissions permissions.Permissions
	// Source is SourceDatabase or SourceConfig.
	Source string
	// HiddenByConfig marks a database set whose name a configuration
	// set takes: the configuration set's permissions apply to its
	// assignments, and it can only be deleted.
	HiddenByConfig bool
	// Templates describes the templates the document names, each with
	// its id and current name. Only the exported reads fill it in.
	Templates []TemplateRef
	// HostProfiles describes the host profiles its enroll_hosts entries
	// name, as Templates does the templates.
	HostProfiles []TemplateRef
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// ReadOnly reports whether the API may not change the set.
func (ps PermissionSet) ReadOnly() bool { return ps.Source == SourceConfig || ps.HiddenByConfig }

// sameView reports whether two audit views marshal to the same JSON, so
// a change that changes nothing is neither written nor recorded.
func sameView(a, b map[string]any) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return bytes.Equal(ja, jb)
}

func configSetID(name string) string { return ConfigSetPrefix + strings.ToLower(name) }

func fromConfig(c config.PermissionSet) PermissionSet {
	return PermissionSet{ID: configSetID(c.Name), Name: c.Name, Description: c.Description,
		Permissions: c.Permissions.Normalize(), Source: SourceConfig}
}

func permSetTarget(ps PermissionSet) audit.Target {
	return audit.Target{Type: "permission_set", ID: ps.ID, Name: ps.Name}
}

func permSetView(ps PermissionSet) map[string]any {
	return map[string]any{"id": ps.ID, "name": ps.Name, "description": ps.Description, "permissions": ps.Permissions}
}

const permSetColumns = `id, name, description, permissions, created_at, updated_at`

func scanPermSet(sc scanner) (PermissionSet, error) {
	var ps PermissionSet
	var desc sql.NullString
	var doc string
	err := sc.Scan(&ps.ID, &ps.Name, &desc, &doc, &ps.CreatedAt, &ps.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return PermissionSet{}, ErrNotFound
	}
	if err != nil {
		return PermissionSet{}, err
	}
	if ps.Permissions, err = permissions.Parse([]byte(doc)); err != nil {
		return PermissionSet{}, err
	}
	ps.Description, ps.Source = desc.String, SourceDatabase
	return ps, nil
}

// withConfig marks a database set that a configuration set hides.
func (s *Service) withConfig(ps PermissionSet) PermissionSet {
	if _, ok := s.cfg().PermissionSets.Find(ps.Name); ok && ps.Source == SourceDatabase {
		ps.HiddenByConfig = true
	}
	return ps
}

// ListPermissionSets returns the configuration file's sets and then the
// database's, each ordered by name.
func (s *Service) ListPermissionSets(ctx context.Context) ([]PermissionSet, error) {
	idx, err := s.templateIndex(ctx)
	if err != nil {
		return nil, err
	}
	out, err := s.listPermissionSets(ctx)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Templates, out[i].HostProfiles = refs(idx, out[i]), profileRefs(idx.profiles(), out[i])
	}
	return out, nil
}

func (s *Service) listPermissionSets(ctx context.Context) ([]PermissionSet, error) {
	var out []PermissionSet
	for _, c := range s.cfg().PermissionSets {
		out = append(out, fromConfig(c))
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT `+permSetColumns+` FROM permission_sets ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		ps, err := scanPermSet(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s.withConfig(ps))
	}
	return out, rows.Err()
}

// getPermSet returns the set with the id, from the configuration file
// for a ConfigSetPrefix id.
func (s *Service) getPermSet(ctx context.Context, q querier, id string) (PermissionSet, error) {
	if name, ok := strings.CutPrefix(id, ConfigSetPrefix); ok {
		c, found := s.cfg().PermissionSets.Find(name)
		if !found || configSetID(c.Name) != id {
			return PermissionSet{}, ErrNotFound
		}
		return fromConfig(c), nil
	}
	ps, err := scanPermSet(q.QueryRowContext(ctx, `SELECT `+permSetColumns+` FROM permission_sets WHERE id = ?`, id))
	if err != nil {
		return PermissionSet{}, err
	}
	return s.withConfig(ps), nil
}

// GetPermissionSet returns the set with the id.
func (s *Service) GetPermissionSet(ctx context.Context, id string) (PermissionSet, error) {
	ps, err := s.getPermSet(ctx, s.st.ReadDB(), id)
	if err != nil {
		return PermissionSet{}, err
	}
	return s.withRefs(ctx, ps)
}

// withRefs fills in the set's Templates.
func (s *Service) withRefs(ctx context.Context, ps PermissionSet) (PermissionSet, error) {
	idx, err := s.templateIndex(ctx)
	if err != nil {
		return PermissionSet{}, err
	}
	ps.Templates, ps.HostProfiles = refs(idx, ps), profileRefs(idx.profiles(), ps)
	return ps, nil
}

// PermissionSetInput is a new set, or a change to one where nil fields
// stay.
type PermissionSetInput struct {
	Name        *string
	Description *string
	Permissions *permissions.Permissions
}

func (in PermissionSetInput) check() error {
	if in.Name != nil && !permissions.ValidSetName(*in.Name) {
		return &InputError{Field: "name", Msg: "must be 1-64 letters, digits, spaces and . _ -, starting with a letter or digit"}
	}
	if in.Description != nil && (utf8.RuneCountInString(*in.Description) > maxDescription || !utf8.ValidString(*in.Description)) {
		return &InputError{Field: "description", Msg: "must be at most 256 characters"}
	}
	if in.Permissions != nil {
		if err := in.Permissions.Validate(); err != nil {
			// Validate's errors are all *permissions.Error.
			pe, _ := errors.AsType[*permissions.Error](err)
			return &InputError{Field: "permissions." + pe.Field, Msg: pe.Msg}
		}
	}
	return nil
}

// nameFree refuses a name the configuration file declares; the database
// refuses its own duplicates.
func (s *Service) nameFree(name string) error {
	if _, ok := s.cfg().PermissionSets.Find(name); ok {
		return ErrNameTaken
	}
	return nil
}

// CreatePermissionSet adds a database set.
func (s *Service) CreatePermissionSet(ctx context.Context, in PermissionSetInput) (PermissionSet, error) {
	if in.Name == nil {
		return PermissionSet{}, &InputError{Field: "name", Msg: "is required"}
	}
	if err := in.check(); err != nil {
		return PermissionSet{}, err
	}
	if err := s.nameFree(*in.Name); err != nil {
		return PermissionSet{}, err
	}
	now := s.clock.Now().UTC()
	ps := PermissionSet{ID: newID(), Name: *in.Name, Source: SourceDatabase, CreatedAt: now, UpdatedAt: now}
	if in.Description != nil {
		ps.Description = *in.Description
	}
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.resolveForWrite(ctx, in.Permissions); err != nil {
			return err
		}
		if in.Permissions != nil {
			ps.Permissions = in.Permissions.Normalize()
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO permission_sets (id, name, description, permissions, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?)`, ps.ID, ps.Name, nullString(ps.Description), ps.Permissions.Encode(), now, now)
		if isUnique(err) {
			return ErrNameTaken
		}
		if err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "permission_set.create", Target: permSetTarget(ps), After: permSetView(ps)})
	})
	if err != nil {
		return PermissionSet{}, err
	}
	return s.refsAfterWrite(ctx, ps), nil
}

// refsAfterWrite fills in the Templates of a set just written. The write
// stands even if the templates can't be read; they are then left out.
func (s *Service) refsAfterWrite(ctx context.Context, ps PermissionSet) PermissionSet {
	if out, err := s.withRefs(ctx, ps); err == nil {
		return out
	}
	return ps
}

// UpdatePermissionSet changes a database set. Sets the configuration
// file declares or hides answer ErrConfigManaged. The streams of every
// user the set reaches end.
func (s *Service) UpdatePermissionSet(ctx context.Context, id string, in PermissionSetInput) (PermissionSet, error) {
	if err := in.check(); err != nil {
		return PermissionSet{}, err
	}
	var ps PermissionSet
	var affected []string
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.resolveForWrite(ctx, in.Permissions); err != nil {
			return err
		}
		var err error
		if ps, err = s.getPermSet(ctx, tx, id); err != nil {
			return err
		}
		if ps.ReadOnly() {
			return ErrConfigManaged
		}
		before := permSetView(ps)
		if in.Name != nil && !strings.EqualFold(*in.Name, ps.Name) {
			if err := s.nameFree(*in.Name); err != nil {
				return err
			}
		}
		if in.Name != nil {
			ps.Name = *in.Name
		}
		if in.Description != nil {
			ps.Description = *in.Description
		}
		if in.Permissions != nil {
			ps.Permissions = in.Permissions.Normalize()
		}
		after := permSetView(ps)
		if sameView(before, after) {
			return errUnchanged
		}
		ps.UpdatedAt = s.clock.Now().UTC()
		_, err = tx.ExecContext(ctx, `UPDATE permission_sets SET name = ?, description = ?, permissions = ?, updated_at = ?
			WHERE id = ?`, ps.Name, nullString(ps.Description), ps.Permissions.Encode(), ps.UpdatedAt, ps.ID)
		if isUnique(err) {
			return ErrNameTaken
		}
		if err != nil {
			return err
		}
		if affected, err = setUsers(ctx, tx, ps.ID); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "permission_set.update", Target: permSetTarget(ps), Before: before, After: after})
	})
	if errors.Is(err, errUnchanged) {
		audit.Skip(ctx)
		return s.refsAfterWrite(ctx, ps), nil
	}
	if err != nil {
		return ps, err
	}
	s.endUsersStreams(affected)
	return s.refsAfterWrite(ctx, ps), nil
}

// DeletePermissionSet deletes a database set and its assignments. A set
// the configuration file hides can be deleted; one it declares answers
// ErrConfigManaged.
func (s *Service) DeletePermissionSet(ctx context.Context, id string) error {
	var affected []string
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		ps, err := s.getPermSet(ctx, tx, id)
		if err != nil {
			return err
		}
		if ps.Source == SourceConfig {
			return ErrConfigManaged
		}
		if affected, err = setUsers(ctx, tx, ps.ID); err != nil {
			return err
		}
		var n int64
		res, err := tx.ExecContext(ctx, `DELETE FROM subject_permission_sets WHERE permission_set_id = ?`, ps.ID)
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		// And the grants of it on servers (§7.17.1).
		if _, err := tx.ExecContext(ctx, `DELETE FROM vm_grants WHERE permission_set_id = ?`, ps.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM permission_sets WHERE id = ?`, ps.ID); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "permission_set.delete", Target: permSetTarget(ps),
			Before: permSetView(ps), Details: map[string]any{"assignments_removed": n}})
	})
	if err == nil {
		s.endUsersStreams(affected)
	}
	return err
}

// setUsers returns the users a set reaches: those it is assigned to, the
// members of the groups it is assigned to, and those it was granted to
// on a server (§7.17.1).
func setUsers(ctx context.Context, q querier, setID string) ([]string, error) {
	assigned, err := assignedUsers(ctx, q, setID)
	if err != nil {
		return nil, err
	}
	granted, err := grantSetUsers(ctx, q, setID)
	return append(assigned, granted...), err
}

func assignedUsers(ctx context.Context, q querier, setID string) ([]string, error) {
	return queryStrings(ctx, q, `SELECT subject_id FROM subject_permission_sets WHERE permission_set_id = ? AND subject_kind = 'user'
		UNION SELECT m.user_id FROM group_members m JOIN subject_permission_sets a
		ON a.subject_kind = 'group' AND a.subject_id = m.group_id WHERE a.permission_set_id = ?`, setID, setID)
}

// Assignment is a user or group a permission set is assigned to.
type Assignment struct {
	// Kind is SubjectUser or SubjectGroup.
	Kind string
	ID   string
	Name string
}

// ListAssignments returns the users and then the groups the permission
// set with the id is assigned to, each ordered by name. A set the
// configuration file no longer declares can still have assignments, so
// the id isn't checked.
func (s *Service) ListAssignments(ctx context.Context, setID string) ([]Assignment, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT 'user', u.id, u.username FROM subject_permission_sets a
		JOIN users u ON a.subject_kind = 'user' AND u.id = a.subject_id WHERE a.permission_set_id = ?
		UNION ALL SELECT 'group', g.id, g.name FROM subject_permission_sets a
		JOIN groups g ON a.subject_kind = 'group' AND g.id = a.subject_id WHERE a.permission_set_id = ?
		ORDER BY 1 DESC, 3 COLLATE NOCASE`, setID, setID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Assignment{}
	for rows.Next() {
		var a Assignment
		if err := rows.Scan(&a.Kind, &a.ID, &a.Name); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func queryStrings(ctx context.Context, q querier, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// endUsersStreams ends every stream of the users, and tells the
// OnAccessChanged functions: what they may see and do changed.
func (s *Service) endUsersStreams(ids []string) {
	set := map[string]bool{}
	for _, id := range ids {
		set[id] = true
	}
	s.streams.cancel(func(e streamEntry) bool { return set[e.userID] })
	s.accessChanged(ids)
}

// subject returns the audit view of a user or group and the users it
// stands for.
func (s *Service) subject(ctx context.Context, q querier, kind, id string) (map[string]any, []string, error) {
	switch kind {
	case SubjectUser:
		u, err := getUser(ctx, q, id)
		if err != nil {
			return nil, nil, err
		}
		return map[string]any{"subject_kind": kind, "subject_id": u.ID, "subject": u.Username}, []string{u.ID}, nil
	case SubjectGroup:
		g, err := s.getGroup(ctx, q, id)
		if err != nil {
			return nil, nil, err
		}
		members, err := queryStrings(ctx, q, `SELECT user_id FROM group_members WHERE group_id = ?`, g.ID)
		if err != nil {
			return nil, nil, err
		}
		return map[string]any{"subject_kind": kind, "subject_id": g.ID, "subject": g.Name}, members, nil
	}
	return nil, nil, ErrNotFound
}

// SetAssigned assigns the permission set to a user or group (kind
// SubjectUser or SubjectGroup), or takes it away. Assigning twice or
// taking away what isn't assigned changes nothing. The streams of every
// user it reaches end.
func (s *Service) SetAssigned(ctx context.Context, kind, subjectID, setID string, assigned bool) error {
	var affected []string
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		details, users, err := s.subject(ctx, tx, kind, subjectID)
		if err != nil {
			return err
		}
		ps, err := s.getPermSet(ctx, tx, setID)
		if err != nil && (!errors.Is(err, ErrNotFound) || assigned) {
			return err
		}
		if errors.Is(err, ErrNotFound) {
			// A set gone from the configuration file can still be
			// taken away.
			ps = PermissionSet{ID: setID}
		}
		if assigned && ps.HiddenByConfig {
			// Assign the declared set that hides it instead.
			return ErrConfigManaged
		}
		var res sql.Result
		action := "permission_set.assign"
		if assigned {
			res, err = tx.ExecContext(ctx, `INSERT INTO subject_permission_sets (subject_kind, subject_id, permission_set_id)
				VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, kind, subjectID, ps.ID)
		} else {
			action = "permission_set.unassign"
			res, err = tx.ExecContext(ctx, `DELETE FROM subject_permission_sets WHERE subject_kind = ? AND subject_id = ?
				AND permission_set_id = ?`, kind, subjectID, ps.ID)
		}
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			if !assigned {
				return ErrNotFound
			}
			return errUnchanged
		}
		affected = users
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: action, Target: permSetTarget(ps), Details: details})
	})
	if errors.Is(err, errUnchanged) {
		audit.Skip(ctx)
		return nil
	}
	if err == nil {
		s.endUsersStreams(affected)
	}
	return err
}

// AssignedSet is a permission set that reaches a user, and how.
type AssignedSet struct {
	Set PermissionSet
	// Via is SubjectUser for a direct assignment, or SubjectGroup.
	Via string
	// GroupID and GroupName name the group, for SubjectGroup.
	GroupID   string
	GroupName string
}

// Access is what reaches a user: their groups, their permission sets and
// the union of those sets' permissions.
type Access struct {
	Groups      []Membership
	Sets        []AssignedSet
	Permissions permissions.Permissions
	// Templates describes the template ids Permissions holds.
	Templates []TemplateRef
	// HostProfiles describes the host profile ids its enroll_hosts
	// entries hold.
	HostProfiles []TemplateRef
}

// Membership is a user's membership of a group.
type Membership struct {
	GroupID   string
	GroupName string
	// Source is MemberLocal or MemberProxy.
	Source string
}

// UserAccess returns the user's groups, permission sets and permissions.
// Sets that no longer exist (removed from the configuration file) are
// skipped.
func (s *Service) UserAccess(ctx context.Context, userID string) (Access, error) {
	q := s.st.ReadDB()
	if _, err := getUser(ctx, q, userID); err != nil {
		return Access{}, err
	}
	var a Access
	rows, err := q.QueryContext(ctx, `SELECT g.id, g.name, m.source FROM group_members m JOIN groups g ON g.id = m.group_id
		WHERE m.user_id = ?`+activeMember+` ORDER BY g.name`, userID, s.proxyMembersActive())
	if err != nil {
		return Access{}, err
	}
	for rows.Next() {
		var m Membership
		if err := rows.Scan(&m.GroupID, &m.GroupName, &m.Source); err != nil {
			_ = rows.Close()
			return Access{}, err
		}
		a.Groups = append(a.Groups, m)
	}
	if err := rows.Close(); err != nil {
		return Access{}, err
	}
	rows, err = q.QueryContext(ctx, `SELECT a.permission_set_id, a.subject_kind, COALESCE(g.id, ''), COALESCE(g.name, '')
		FROM subject_permission_sets a LEFT JOIN groups g ON a.subject_kind = 'group' AND g.id = a.subject_id
		WHERE (a.subject_kind = 'user' AND a.subject_id = ?)
		OR (a.subject_kind = 'group' AND a.subject_id IN (SELECT m.group_id FROM group_members m WHERE m.user_id = ?`+activeMember+`))
		ORDER BY a.subject_kind DESC, g.name, a.permission_set_id`, userID, userID, s.proxyMembersActive())
	if err != nil {
		return Access{}, err
	}
	var assigned []AssignedSet
	for rows.Next() {
		var r AssignedSet
		if err := rows.Scan(&r.Set.ID, &r.Via, &r.GroupID, &r.GroupName); err != nil {
			_ = rows.Close()
			return Access{}, err
		}
		assigned = append(assigned, r)
	}
	if err := rows.Close(); err != nil {
		return Access{}, err
	}
	idx, err := s.templateIndex(ctx)
	if err != nil {
		return Access{}, err
	}
	var docs []permissions.Permissions
	for _, r := range assigned {
		ps, err := s.getPermSet(ctx, q, r.Set.ID)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return Access{}, err
		}
		ps.Templates, ps.HostProfiles = refs(idx, ps), profileRefs(idx.profiles(), ps)
		r.Set = ps
		a.Sets = append(a.Sets, r)
		docs = append(docs, s.effective(idx, ps))
	}
	a.Permissions = permissions.Union(docs...)
	a.Templates = effectiveRefs(idx, a.Permissions)
	a.HostProfiles = profileRefs(idx.profiles(), PermissionSet{Source: SourceDatabase, Permissions: a.Permissions})
	return a, nil
}

// effective is the document that applies for a set, with template ids: a
// configuration set's, its names resolved, for a database set it hides.
func (s *Service) effective(idx templateIndex, ps PermissionSet) permissions.Permissions {
	if ps.HiddenByConfig {
		if c, ok := s.cfg().PermissionSets.Find(ps.Name); ok {
			return resolveDeclared(idx, c.Permissions)
		}
	}
	if ps.Source == SourceConfig {
		return resolveDeclared(idx, ps.Permissions)
	}
	return ps.Permissions
}

// Permissions returns the union of the permission sets that reach the
// user, directly or through their groups. Admins can do everything
// whatever their sets hold; callers check IsAdmin first.
func (s *Service) Permissions(ctx context.Context, userID string) (permissions.Permissions, error) {
	a, err := s.UserAccess(ctx, userID)
	return a.Permissions, err
}
