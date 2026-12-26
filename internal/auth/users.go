package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/loginshell"
)

// Profile limits.
const (
	maxDisplayName = 128
	maxEmail       = 254
)

var (
	// ErrSelf means an admin tried to demote or disable themselves.
	ErrSelf = errors.New("auth: you can't change your own role or disable yourself")
	// ErrLastAdmin means the change would leave no enabled admin.
	ErrLastAdmin = errors.New("auth: the last enabled admin can't be demoted or disabled")
)

// GetUser returns the user with the id.
func (s *Service) GetUser(ctx context.Context, id string) (User, error) {
	return getUser(ctx, s.st.ReadDB(), id)
}

// UserByName returns the user with the username, matched without regard
// to case, or ErrNotFound.
func (s *Service) UserByName(ctx context.Context, name string) (User, error) {
	return getUserByName(ctx, s.st.ReadDB(), name)
}

// ListUsers returns up to limit users ordered by name, after the name
// after.
func (s *Service) ListUsers(ctx context.Context, after string, limit int) ([]User, error) {
	return listUsers(ctx, s.st.ReadDB(), after, limit)
}

// checkDisplayName and checkEmail validate the optional profile fields;
// "" clears them.
func checkDisplayName(v string) error {
	if utf8.RuneCountInString(v) > maxDisplayName || !utf8.ValidString(v) || strings.TrimSpace(v) != v ||
		strings.IndexFunc(v, unicode.IsControl) >= 0 {
		return &InputError{Field: "display_name", Msg: "must be at most 128 characters, without control characters or surrounding spaces"}
	}
	return nil
}

func checkEmail(v string) error {
	if v == "" {
		return nil
	}
	a, err := mail.ParseAddress(v)
	if err != nil || a.Address != v || a.Name != "" || len(v) > maxEmail {
		return &InputError{Field: "email", Msg: "must be a plain email address such as vera@example.com"}
	}
	return nil
}

// Profile is a change to a user's profile; nil fields stay, and "" clears
// a field.
type Profile struct {
	DisplayName *string
	Email       *string
	// HomeExcludes are the user's own exclude patterns (§7.9.5).
	HomeExcludes *[]string
	// LoginShell is the user's chosen login shell (§7.9.2): a name
	// users.login_shells offers, or "" for the image's default. Only
	// the user's own profile change sets it.
	LoginShell *string
}

func (pr Profile) check() error {
	if pr.DisplayName != nil {
		if err := checkDisplayName(*pr.DisplayName); err != nil {
			return err
		}
	}
	if pr.HomeExcludes != nil {
		list := *pr.HomeExcludes
		problems := config.CheckExcludes(list)
		if p, ok := problems[-1]; ok {
			return &InputError{Field: "home_excludes", Msg: p}
		}
		for i := range list {
			if p, ok := problems[i]; ok {
				return &InputError{Field: "home_excludes", Msg: fmt.Sprintf("the pattern %q %s", list[i], p)}
			}
		}
	}
	if pr.Email != nil {
		return checkEmail(*pr.Email)
	}
	return nil
}

func (pr Profile) apply(u *User) {
	if pr.DisplayName != nil {
		u.DisplayName = *pr.DisplayName
	}
	if pr.Email != nil {
		u.Email = *pr.Email
	}
	if pr.HomeExcludes != nil {
		u.HomeExcludes = slices.Clone(*pr.HomeExcludes)
	}
	if pr.LoginShell != nil {
		u.LoginShell = *pr.LoginShell
	}
}

// checkLoginShell refuses a login shell users.login_shells doesn't
// offer, unless it is the one the user has already, so a shell an admin
// took off the list doesn't refuse the user's other changes.
func checkLoginShell(name, cur string, allowed []string) error {
	if name == cur || loginshell.Offered(name, allowed) {
		return nil
	}
	if len(allowed) == 0 {
		return &InputError{Field: "login_shell", Msg: "must be empty: no login shell is offered"}
	}
	return &InputError{Field: "login_shell", Msg: fmt.Sprintf("must be empty or one of %s", strings.Join(allowed, ", "))}
}

// errUnchanged is what a change function returns when there is nothing
// to do: nothing is written or recorded.
var errUnchanged = errors.New("auth: unchanged")

// change loads the user with the id in a write transaction, lets fn
// change it, writes it and records action with the before and after.
// fn returning an error rolls everything back; errUnchanged skips the
// write and the entry.
func (s *Service) change(ctx context.Context, id, action string, fn func(tx *sql.Tx, u *User) error) (User, error) {
	return s.changeDetails(ctx, id, action, func(tx *sql.Tx, u *User, _ map[string]any) error { return fn(tx, u) })
}

// changeDetails is change whose fn also fills the audit entry's details.
func (s *Service) changeDetails(ctx context.Context, id, action string, fn func(tx *sql.Tx, u *User, details map[string]any) error) (User, error) {
	var u User
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if u, err = getUser(ctx, tx, id); err != nil {
			return err
		}
		before := userView(u)
		details := map[string]any{}
		if err := fn(tx, &u, details); err != nil {
			return err
		}
		if err := updateUser(ctx, tx, u); err != nil {
			return err
		}
		if len(details) == 0 {
			details = nil
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: action, Target: userTarget(u), Before: before, After: userView(u),
			Details: details})
	})
	if errors.Is(err, errUnchanged) {
		audit.Skip(ctx)
		return u, nil
	}
	return u, err
}

// UpdateProfile changes the signed-in user's profile.
func (s *Service) UpdateProfile(ctx context.Context, id string, pr Profile) (User, error) {
	if err := pr.check(); err != nil {
		return User{}, err
	}
	allowed := s.cfg().Users.LoginShells
	return s.change(ctx, id, "user.update", func(_ *sql.Tx, u *User) error {
		if pr.LoginShell != nil {
			if err := checkLoginShell(*pr.LoginShell, u.LoginShell, allowed); err != nil {
				return err
			}
		}
		pr.apply(u)
		return nil
	})
}

// UserChange is an admin's change to a user; nil fields stay.
type UserChange struct {
	Role    *string
	Profile Profile
}

// AuditAdminLost is set in the details of an audit entry that made an admin
// no longer one without a change of their role: they were disabled, or
// unlinked from the proxy identity whose admin group they were in.
const AuditAdminLost = "admin_lost"

// UpdateUser applies an admin's change. An admin can't change their own
// role, and the last enabled admin can't be demoted.
func (s *Service) UpdateUser(ctx context.Context, by *Principal, id string, c UserChange) (User, error) {
	if c.Role != nil && !ValidRole(*c.Role) {
		return User{}, &InputError{Field: "role", Msg: "must be developer or admin"}
	}
	if err := c.Profile.check(); err != nil {
		return User{}, err
	}
	roleChanged := false
	var revoked []string
	u, err := s.change(ctx, id, "user.update", func(tx *sql.Tx, u *User) error {
		if c.Role != nil && *c.Role != u.Role {
			if u.ID == by.User.ID {
				return ErrSelf
			}
			if err := s.keepAnAdmin(ctx, tx, *u); err != nil {
				return err
			}
			if u.Role == RoleAdmin {
				// Admin-scope tokens are for admins only, and so are
				// tokens made for other users.
				ids, err := s.revokeUserTokens(ctx, tx, *u, ScopeAdmin, "demoted")
				if err != nil {
					return err
				}
				if revoked, err = s.revokeCreatedTokens(ctx, tx, *u, "creator demoted"); err != nil {
					return err
				}
				revoked = append(revoked, ids...)
			}
			// A link invite was made for the old role.
			if _, err := s.revokeLinkInvites(ctx, tx, u.ID, "role_changed"); err != nil {
				return err
			}
			u.Role = *c.Role
			roleChanged = true
		}
		c.Profile.apply(u)
		return nil
	})
	if err == nil && roleChanged {
		// Open streams were filtered for the old role; this also ends
		// those of the revoked tokens.
		s.endUserStreams(u.ID)
		s.endTokenStreams(revoked...)
	}
	return u, err
}

// keepAnAdmin refuses a change that takes u out of the enabled admins
// when u is the last one.
func (s *Service) keepAnAdmin(ctx context.Context, tx *sql.Tx, u User) error {
	if u.Role != RoleAdmin || u.Disabled() {
		return nil
	}
	n, err := countEnabledAdmins(ctx, tx)
	if err != nil {
		return err
	}
	if n <= 1 {
		return ErrLastAdmin
	}
	return nil
}

// SetDisabled disables or enables a user. Disabling ends their sessions,
// revokes their API tokens and pending link invites, and schedules their volumes for deletion after
// retention.offboarded_volumes (PRD §7.26.2); enabling clears both. An
// admin can't disable themselves, nor the last enabled admin.
func (s *Service) SetDisabled(ctx context.Context, by *Principal, id string, disabled bool) (User, error) {
	action := "user.enable"
	if disabled {
		action = "user.disable"
	}
	var revoked []string
	u, err := s.changeDetails(ctx, id, action, func(tx *sql.Tx, u *User, details map[string]any) error {
		if u.Disabled() == disabled {
			return errUnchanged
		}
		if !disabled {
			u.DisabledAt = time.Time{}
			// What enabling clears is kept in the entry (§7.26.2).
			if cleared := u.clearOffboarding(); cleared != nil {
				details["offboarding_cleared"] = cleared
			}
			return noteSyncHomeDeletingTx(ctx, tx, u.ID, details)
		}
		if u.ID == by.User.ID {
			return ErrSelf
		}
		if err := s.keepAnAdmin(ctx, tx, *u); err != nil {
			return err
		}
		if s.StillAdmin(*u) {
			// Said in the review of a break-glass grant (§7.35.7).
			details[AuditAdminLost] = true
		}
		now := s.clock.Now().UTC()
		u.DisabledAt = now
		u.VolumesDeleteAfter = now.Add(s.cfg().Retention.OffboardedVolumes.Std())
		if _, err := deleteUserSessions(ctx, tx, u.ID, ""); err != nil {
			return err
		}
		if _, err := s.revokeUserTokens(ctx, tx, *u, "", "disabled"); err != nil {
			return err
		}
		if _, err := s.revokeLinkInvites(ctx, tx, u.ID, "disabled"); err != nil {
			return err
		}
		var err error
		revoked, err = s.revokeCreatedTokens(ctx, tx, *u, "creator disabled")
		return err
	})
	if err == nil && disabled {
		s.endUserStreams(u.ID)
		s.endTokenStreams(revoked...)
		s.userDisabled(u.ID)
	}
	if err == nil && !disabled {
		s.userEnabled(u.ID)
	}
	return u, err
}

// OnUserEnabled registers fn to be called with a user's id after the
// user is enabled again, so the agents of their servers write their keys
// for direct access again (§7.12).
func (s *Service) OnUserEnabled(fn func(userID string)) {
	s.hooksMu.Lock()
	defer s.hooksMu.Unlock()
	s.enabledHooks = append(s.enabledHooks, fn)
}

// userEnabled calls the OnUserEnabled functions.
func (s *Service) userEnabled(id string) {
	s.hooksMu.Lock()
	hooks := slices.Clone(s.enabledHooks)
	s.hooksMu.Unlock()
	for _, fn := range hooks {
		fn(id)
	}
}

// OnUserDisabled registers fn to be called with a user's id after the
// user is disabled, so services holding the user's connections, such as
// the SSH gateway, end them (§7.26.2).
func (s *Service) OnUserDisabled(fn func(userID string)) {
	s.hooksMu.Lock()
	defer s.hooksMu.Unlock()
	s.disabledHooks = append(s.disabledHooks, fn)
}

// OnKeyDeleted registers fn to be called with a user's id and a key's
// after the key is deleted, so the gateway ends the connections the key
// opened.
func (s *Service) OnKeyDeleted(fn func(userID, keyID string)) {
	s.hooksMu.Lock()
	defer s.hooksMu.Unlock()
	s.keyHooks = append(s.keyHooks, fn)
}

// OnKeyAdded registers fn to be called with a user's id after the user
// registered a key, so the agents of servers that allow direct access
// write it (§7.12).
func (s *Service) OnKeyAdded(fn func(userID string)) {
	s.hooksMu.Lock()
	defer s.hooksMu.Unlock()
	s.addedHooks = append(s.addedHooks, fn)
}

// keyAdded calls the OnKeyAdded functions.
func (s *Service) keyAdded(userID string) {
	s.hooksMu.Lock()
	hooks := slices.Clone(s.addedHooks)
	s.hooksMu.Unlock()
	for _, fn := range hooks {
		fn(userID)
	}
}

// OnProxyUnlinked registers fn to be called with a user's id after the
// account's link to its proxy identity is removed, so the gateway ends
// the connections whoever held the identity may have opened.
func (s *Service) OnProxyUnlinked(fn func(userID string)) {
	s.hooksMu.Lock()
	defer s.hooksMu.Unlock()
	s.unlinkHooks = append(s.unlinkHooks, fn)
}

// OnAccessChanged registers fn to be called with the ids of users whose
// role, groups or permission sets may have changed, whenever their event
// streams are ended for it, so the gateway can end connections that use
// a permission the users no longer have (§7.11.4).
func (s *Service) OnAccessChanged(fn func(userIDs []string)) {
	s.hooksMu.Lock()
	defer s.hooksMu.Unlock()
	s.accessHooks = append(s.accessHooks, fn)
}

// accessChanged calls the OnAccessChanged functions.
func (s *Service) accessChanged(ids []string) {
	if len(ids) == 0 {
		return
	}
	s.hooksMu.Lock()
	hooks := slices.Clone(s.accessHooks)
	s.hooksMu.Unlock()
	for _, fn := range hooks {
		fn(ids)
	}
}

// userDisabled calls the OnUserDisabled functions, and forgets a role
// from the proxy's admin group, which enabling the user again doesn't
// give back.
func (s *Service) userDisabled(id string) {
	s.groupAdmins.forget(id)
	s.hooksMu.Lock()
	hooks := slices.Clone(s.disabledHooks)
	s.hooksMu.Unlock()
	for _, fn := range hooks {
		fn(id)
	}
}

// keyDeleted calls the OnKeyDeleted functions.
func (s *Service) keyDeleted(userID, keyID string) {
	s.hooksMu.Lock()
	hooks := slices.Clone(s.keyHooks)
	s.hooksMu.Unlock()
	for _, fn := range hooks {
		fn(userID, keyID)
	}
}

// proxyUnlinked calls the OnProxyUnlinked functions.
func (s *Service) proxyUnlinked(id string) {
	s.hooksMu.Lock()
	hooks := slices.Clone(s.unlinkHooks)
	s.hooksMu.Unlock()
	for _, fn := range hooks {
		fn(id)
	}
}

// NewUser is an admin's new built-in user.
type NewUser struct {
	Username string
	Role     string
	// Password is temporary: the user must change it at the first
	// sign-in.
	Password string
	Profile  Profile
}

func checkNewAccount(username, password string) error {
	if !config.ValidUsername(username) {
		return &InputError{Field: "username", Msg: "must be 1-128 letters, digits and . _ @ + -, starting with a letter or digit"}
	}
	if msg := PasswordProblem(password); msg != "" {
		return &InputError{Field: "password", Msg: msg}
	}
	return nil
}

// CreateUser adds a built-in user with a temporary password and the next
// UID.
func (s *Service) CreateUser(ctx context.Context, in NewUser) (User, error) {
	if err := checkNewAccount(in.Username, in.Password); err != nil {
		return User{}, err
	}
	if !ValidRole(in.Role) {
		return User{}, &InputError{Field: "role", Msg: "must be developer or admin"}
	}
	if err := in.Profile.check(); err != nil {
		return User{}, err
	}
	hash, err := s.hasher.Hash(ctx, in.Password)
	if err != nil {
		return User{}, s.busy(err)
	}
	u := User{ID: newID(), Username: in.Username, Role: in.Role, Source: SourceBuiltin, PasswordHash: hash,
		MustChangePassword: true, CreatedAt: s.clock.Now().UTC()}
	in.Profile.apply(&u)
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		if err := insertUser(ctx, tx, &u, s.cfg().Users.UIDBase); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "user.create", Target: userTarget(u), After: userView(u),
			Details: map[string]any{"uid": u.UID}})
	})
	return u, err
}
