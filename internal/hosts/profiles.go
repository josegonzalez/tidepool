// Package hosts manages registered hosts (PRD §7.35): host profiles and
// their versions, hosts enrolled with an agent or registered agentless,
// and their labels.
//
// A host profile is the registered-host counterpart of a template
// (§7.35.2): each version stores only the fields an admin set (its
// spec), and the profile in effect is host_defaults with the spec
// applied, worked out whenever it is read, so a change to host_defaults
// reaches every profile without a new version. A new version applies to
// the profile's hosts at once, since nothing is recreated.
package hosts

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/agentlimit"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/store"
)

var (
	// ErrNotFound means there is no such profile, version or host.
	ErrNotFound = errors.New("hosts: not found")
	// ErrNameTaken means another profile, or another live host, has the
	// name, in any case.
	ErrNameTaken = errors.New("hosts: name taken")
	// ErrVersionConflict means the profile's current version isn't the
	// one the change was made from: someone else published since.
	ErrVersionConflict = errors.New("hosts: the profile changed since it was read")
	// ErrRenamed means the profile's name isn't the one the change was made
	// from.
	ErrRenamed = errors.New("hosts: the profile was renamed since it was read")
	// ErrProfileInUse means a live host, a join token that can still be
	// used or a permission set names the profile, which then can't be
	// deleted.
	ErrProfileInUse = errors.New("hosts: a host, a join token or a permission set uses the profile")

	errUnchanged = errors.New("hosts: unchanged")
)

// InvalidError is a name or spec that breaks the rules: each problem
// starts with the key it is about.
type InvalidError struct {
	Problems []string
}

func (e *InvalidError) Error() string { return "hosts: " + strings.Join(e.Problems, "; ") }

// Field is the key of the first problem.
func (e *InvalidError) Field() string {
	key, _, _ := strings.Cut(e.Problems[0], ":")
	return key
}

func invalid(problems ...string) error { return &InvalidError{Problems: problems} }

// Profile is a host profile at its current version.
type Profile struct {
	ID      string
	Name    string
	Version int
	// Spec is the fields the current version sets.
	Spec config.HostProfileSpec
	// Settings is the profile in effect: host_defaults with Spec
	// applied.
	Settings config.HostProfileSettings
	// Problems lists what makes Settings invalid against the
	// host_defaults in effect. Settings then decide nothing: what they
	// would allow is refused, never taken from host_defaults (§7.35.2).
	Problems []string
	// PublishedBy is the user who published the current version, and
	// PublishedByName their username.
	PublishedBy     string
	PublishedByName string
	PublishedAt     time.Time
	CreatedAt       time.Time
	UpdatedAt       time.Time
	// Hosts is how many live hosts use the profile.
	Hosts int
}

// Version is one published version of a profile.
type Version struct {
	ProfileID       string
	Version         int
	Spec            config.HostProfileSpec
	Settings        config.HostProfileSettings
	Problems        []string
	PublishedBy     string
	PublishedByName string
	PublishedAt     time.Time
}

// Options configures a Service.
type Options struct {
	Store    *store.Store
	Recorder *audit.Recorder
	// Config returns the configuration in effect, for host_defaults.
	// Required.
	Config func() *config.Config
	Clock  clock.Clock
	Logger *slog.Logger
	// Changed, when set, is called after a profile is created, renamed
	// or deleted, as the declared permission sets name profiles by name.
	Changed func(ctx context.Context)
	// Keys pins the SSH host keys admins paste; one of its own over
	// Store when nil.
	Keys *hostkeys.Service
	// Tokens makes and revokes host join tokens. Required for join
	// tokens and deregistration.
	Tokens Tokens
	// Creator returns a user as they are now, with their permissions, and
	// false for one who is gone or disabled: the maker of a host join
	// token, and whoever connects to a host (Access). Required for both:
	// without it no token enrolls a host and nobody reaches one.
	Creator CreatorFunc
	// Feed, when set, shows admins what hosts' agents can't do.
	Feed *activity.Feed
	// TryName asks a host's sshd, through its agent, whether it takes a
	// certificate that names the host alone for the login (TryNames).
	TryName func(ctx context.Context, h Host, login string) (bool, error)
}

// CreatorFunc looks up a user for Options.Creator. It must not write
// to the store, as it is called inside a transaction.
type CreatorFunc func(ctx context.Context, userID string) (Caller, bool, error)

// Service manages host profiles and hosts.
type Service struct {
	st      *store.Store
	rec     *audit.Recorder
	cfg     func() *config.Config
	clock   clock.Clock
	log     *slog.Logger
	tokens  Tokens
	keys    *hostkeys.Service
	changed func(ctx context.Context)
	creator CreatorFunc
	feed    *activity.Feed
	// reports bound each host's trust reports (TrustReported).
	reports *agentlimit.Limits
	// enforceReports bound its enforcement reports likewise.
	enforceReports *agentlimit.Limits
	// nameReports bound its reports of what certificates name likewise.
	nameReports *agentlimit.Limits
	// nameChecks bound NamesRefused, and nameCalls NamesCall.
	nameChecks *agentlimit.Limits
	nameCalls  *agentlimit.Limits
	tryName    func(ctx context.Context, h Host, login string) (bool, error)
	// namesMu guards the three below, and what they are compared with.
	namesMu sync.Mutex
	// namesOpened counts how often each host's agent connected, and
	// namesTrying holds the hosts being tried (TryNames), and namesLogin
	// the login each last took a certificate that names the host for.
	namesOpened map[string]int
	namesTrying map[string]bool
	namesLogin  map[string]string
	// onTrust are called when a report changes a host's trust (OnPolicy).
	onTrust []func(hostID string)
	// onAccess are the OnAccess functions.
	onAccess []func(hostID string)
	// onRequest are the OnRequest functions.
	onRequest []func(id string)
	// onBreakGlass are the OnBreakGlass functions.
	onBreakGlass []func(grantID string)
	// probes is when agentless hosts are checked (RunHealth).
	probes prober
	// direct is set by EnableDirect. directCerts and directReports bound
	// what users ask for and agents say of direct logins, directPushes are
	// the lists given to agents, and directKick wakes RunDirect.
	direct        *DirectOptions
	directCerts   *agentlimit.Limits
	directReports *agentlimit.Limits
	directPushes  directPushes
	directKick    chan struct{}
}

// New returns a Service.
func New(o Options) *Service {
	s := &Service{st: o.Store, rec: o.Recorder, cfg: o.Config, clock: o.Clock, log: o.Logger, tokens: o.Tokens, keys: o.Keys, changed: o.Changed,
		creator: o.Creator, feed: o.Feed, reports: agentlimit.New(trustReports, time.Hour, agentlimit.MaxAgents),
		enforceReports: agentlimit.New(trustReports, time.Hour, agentlimit.MaxAgents),
		nameReports:    agentlimit.New(trustReports, time.Hour, agentlimit.MaxAgents), tryName: o.TryName,
		namesOpened: map[string]int{}, namesTrying: map[string]bool{}, namesLogin: map[string]string{},
		nameChecks:    agentlimit.New(namesChecks, namesCheckEvery, agentlimit.MaxAgents),
		nameCalls:     agentlimit.New(namesCalls, namesCallEvery, agentlimit.MaxAgents),
		directCerts:   agentlimit.New(directCerts, directCertEvery, agentlimit.MaxAgents),
		directReports: agentlimit.New(directReports, directReportEvery, agentlimit.MaxAgents),
		directPushes:  directPushes{busy: map[string]chan struct{}{}, given: map[string]directGiven{}, opened: map[string]int{}},
		directKick:    make(chan struct{}, 1)}
	if s.clock == nil {
		s.clock = clock.New()
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.keys == nil {
		s.keys = hostkeys.New(hostkeys.Options{Store: s.st, Recorder: s.rec, Clock: s.clock, Logger: s.log})
	}
	if s.changed == nil {
		s.changed = func(context.Context) {}
	}
	if s.creator == nil {
		s.creator = func(context.Context, string) (Caller, bool, error) { return Caller{}, false, nil }
	}
	return s
}

// SetFeed sets Options.Feed, for a server that makes the feed after this
// service. Call it before serving.
func (s *Service) SetFeed(f *activity.Feed) { s.feed = f }

// SetTokens sets Options.Tokens, for a server that makes the join token
// service after this one. Call it before serving.
func (s *Service) SetTokens(t Tokens) { s.tokens = t }

func newID() string { return strings.ToLower(rand.Text()) }

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidName reports whether s can name a host profile or a host: 1-64
// letters, digits and . _ -, starting with a letter or digit.
func ValidName(s string) bool { return nameRE.MatchString(s) }

// idRE is what a host's or server's id looks like, in any case, as names
// match.
var idRE = regexp.MustCompile(`^[A-Za-z2-7]{26}$`)

// ValidHostName reports whether s can name a host: ValidName, and not
// shaped like an id, which reaches the server or host that has it
// (§7.11.2) and must reach nothing else once that is gone.
func ValidHostName(s string) bool { return ValidName(s) && !idRE.MatchString(s) }

func checkName(name string) error {
	if !ValidName(name) {
		return invalid("name: must be 1-64 letters, digits, ., _ and -, starting with a letter or digit")
	}
	return nil
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type scanner interface{ Scan(dest ...any) error }

// resolve works out a spec against the configuration, keeping its
// problems rather than failing.
func resolve(c *config.Config, spec config.HostProfileSpec) (config.HostProfileSettings, []string) {
	s, err := c.ResolveHostProfile(spec)
	var ve *config.ValidationError
	if errors.As(err, &ve) {
		return s, ve.Problems
	}
	return s, nil
}

// checkSpec resolves a spec to publish, refusing one with problems.
func (s *Service) checkSpec(spec config.HostProfileSpec) (config.HostProfileSettings, error) {
	settings, problems := resolve(s.cfg(), spec)
	if spec == "" {
		// Never read as one that sets nothing, which is "{}".
		problems = []string{"spec: must be a JSON object"}
	}
	if len(problems) > 0 {
		return settings, invalid(problems...)
	}
	return settings, nil
}

const profileQuery = `SELECT p.id, p.name, p.current_version, v.spec, v.published_by, COALESCE(u.username, ''), v.published_at,
	p.created_at, p.updated_at,
	(SELECT count(*) FROM hosts h WHERE h.profile_id = p.id AND h.deregistered_at IS NULL)
	FROM host_profiles p
	JOIN host_profile_versions v ON v.profile_id = p.id AND v.version = p.current_version
	LEFT JOIN users u ON u.id = v.published_by`

func scanProfile(c *config.Config, sc scanner) (Profile, error) {
	var p Profile
	var spec string
	err := sc.Scan(&p.ID, &p.Name, &p.Version, &spec, &p.PublishedBy, &p.PublishedByName, &p.PublishedAt, &p.CreatedAt,
		&p.UpdatedAt, &p.Hosts)
	if errors.Is(err, sql.ErrNoRows) {
		return Profile{}, ErrNotFound
	}
	if err != nil {
		return Profile{}, err
	}
	p.Spec = config.HostProfileSpec(spec)
	p.Settings, p.Problems = resolve(c, p.Spec)
	return p, nil
}

func getProfile(ctx context.Context, c *config.Config, q querier, id string) (Profile, error) {
	return scanProfile(c, q.QueryRowContext(ctx, profileQuery+` WHERE p.id = ?`, id))
}

// Profiles returns every host profile, by name.
func (s *Service) Profiles(ctx context.Context) ([]Profile, error) {
	c := s.cfg()
	rows, err := s.st.ReadDB().QueryContext(ctx, profileQuery+` ORDER BY p.name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Profile
	for rows.Next() {
		p, err := scanProfile(c, rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Profile returns the profile with the id.
func (s *Service) Profile(ctx context.Context, id string) (Profile, error) {
	return getProfile(ctx, s.cfg(), s.st.ReadDB(), id)
}

// FindProfile returns the profile with the id or, failing that, the
// name, in any case.
func (s *Service) FindProfile(ctx context.Context, ref string) (Profile, error) {
	return findProfile(ctx, s.cfg(), s.st.ReadDB(), ref)
}

func findProfile(ctx context.Context, c *config.Config, q querier, ref string) (Profile, error) {
	p, err := getProfile(ctx, c, q, ref)
	if !errors.Is(err, ErrNotFound) {
		return p, err
	}
	return scanProfile(c, q.QueryRowContext(ctx, profileQuery+` WHERE p.name = ?`, ref))
}

func profileTarget(id, name string) audit.Target {
	return audit.Target{Type: "host_profile", ID: id, Name: name}
}

// specAudit is a spec as the audit log keeps it.
func specAudit(spec config.HostProfileSpec) map[string]any { return spec.Map() }

func insertVersion(ctx context.Context, tx *sql.Tx, id string, version int, spec config.HostProfileSpec, by string, at time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO host_profile_versions (profile_id, version, spec, published_by, published_at)
		VALUES (?, ?, ?, ?, ?)`, id, version, string(spec), by, at)
	return err
}

// CreateProfile adds a host profile with spec as version 1, published by
// the user with the id by, audited as host_profile.create.
func (s *Service) CreateProfile(ctx context.Context, by, name string, spec config.HostProfileSpec) (Profile, error) {
	if err := checkName(name); err != nil {
		return Profile{}, err
	}
	if _, err := s.checkSpec(spec); err != nil {
		return Profile{}, err
	}
	now := s.clock.Now().UTC()
	id := newID()
	var p Profile
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO host_profiles (id, name, current_version, created_at, updated_at)
			VALUES (?, ?, 1, ?, ?)`, id, name, now, now)
		if isUnique(err) {
			return ErrNameTaken
		}
		if err != nil {
			return err
		}
		if err := insertVersion(ctx, tx, id, 1, spec, by, now); err != nil {
			return err
		}
		if p, err = getProfile(ctx, s.cfg(), tx, id); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "host_profile.create", Target: profileTarget(id, name),
			After: map[string]any{"name": name, "version": 1, "spec": specAudit(spec)}})
	})
	if err != nil {
		return Profile{}, err
	}
	s.changed(ctx)
	return p, nil
}

// ProfileChange is a change to a profile: a new name, a new spec to
// publish as the next version, or both. Nil fields stay.
type ProfileChange struct {
	Name *string
	Spec *config.HostProfileSpec
	// BaseVersion, when set, is the version the new spec was made from:
	// publishing answers ErrVersionConflict if the current version is
	// another.
	BaseVersion *int
	// BaseName, when set, is the name the change was made from: a change to
	// a profile that has another answers ErrRenamed, as a rename makes no
	// version.
	BaseName *string
}

// Published is what a change did.
type Published struct {
	Profile Profile
	// NewVersion reports whether a version was published.
	NewVersion bool
	// Changed lists the dotted keys the new version changes, in value or
	// in being set or inherited; empty when no version was published.
	Changed []string
}

// UpdateProfile renames a profile, publishes a new version of it, or
// both, in one transaction, as the user with the id by. A spec equal to
// the current one publishes nothing, and one made from another version
// than the current answers ErrVersionConflict. Audited as
// host_profile.rename and host_profile.publish.
func (s *Service) UpdateProfile(ctx context.Context, by, id string, c ProfileChange) (Published, error) {
	if c.Name != nil {
		if err := checkName(*c.Name); err != nil {
			return Published{}, err
		}
	}
	var next config.HostProfileSettings
	if c.Spec != nil {
		var err error
		if next, err = s.checkSpec(*c.Spec); err != nil {
			return Published{}, err
		}
	}
	var out Published
	renamed := false
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		cfg := s.cfg()
		p, err := getProfile(ctx, cfg, tx, id)
		if err != nil {
			return err
		}
		if c.Spec != nil && c.BaseVersion != nil && *c.BaseVersion != p.Version {
			return ErrVersionConflict
		}
		if c.BaseName != nil && *c.BaseName != p.Name {
			return ErrRenamed
		}
		did := false
		now := s.clock.Now().UTC()
		name := p.Name
		if c.Name != nil && *c.Name != p.Name {
			_, err := tx.ExecContext(ctx, `UPDATE host_profiles SET name = ?, updated_at = ? WHERE id = ?`, *c.Name, now, id)
			if isUnique(err) {
				return ErrNameTaken
			}
			if err != nil {
				return err
			}
			name = *c.Name
			renamed = true
			if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "host_profile.rename", Target: profileTarget(id, name),
				Before: map[string]any{"name": p.Name}, After: map[string]any{"name": name}}); err != nil {
				return err
			}
			did = true
		}
		if c.Spec != nil && *c.Spec != p.Spec {
			version := p.Version + 1
			if err := insertVersion(ctx, tx, id, version, *c.Spec, by, now); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE host_profiles SET current_version = ?, updated_at = ? WHERE id = ?`,
				version, now, id); err != nil {
				return err
			}
			out.NewVersion = true
			out.Changed = config.ChangedHostProfileKeys(p.Settings, next, p.Spec, *c.Spec)
			if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "host_profile.publish", Target: profileTarget(id, name),
				Before:  map[string]any{"version": p.Version, "spec": specAudit(p.Spec)},
				After:   map[string]any{"version": version, "spec": specAudit(*c.Spec)},
				Details: map[string]any{"changed": out.Changed, "hosts": p.Hosts}}); err != nil {
				return err
			}
			did = true
		}
		if !did {
			out.Profile = p
			return errUnchanged
		}
		out.Profile, err = getProfile(ctx, cfg, tx, id)
		return err
	})
	if errors.Is(err, errUnchanged) {
		audit.Skip(ctx)
		return out, nil
	}
	if err != nil {
		return Published{}, err
	}
	if renamed {
		s.changed(ctx)
	}
	if out.NewVersion {
		s.accessChanged("")
	}
	return out, nil
}

// DeleteProfile deletes a profile and its versions, audited as
// host_profile.delete. A profile a live host or a usable join token
// names answers ErrProfileInUse; deregistered hosts keep only its id.
func (s *Service) DeleteProfile(ctx context.Context, id string) error {
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		p, err := getProfile(ctx, s.cfg(), tx, id)
		if err != nil {
			return err
		}
		var tokens int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM join_tokens WHERE profile_id = ? AND used_at IS NULL
			AND revoked_at IS NULL AND expires_at > ?`, id, s.clock.Now().UTC()).Scan(&tokens); err != nil {
			return err
		}
		// A permission set stored in the database names the profile by
		// id in an enroll_hosts entry.
		var sets int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM permission_sets ps, json_each(ps.permissions, '$.enroll_hosts') e,
			json_each(e.value, '$.profiles') p WHERE p.value = ?`, id).Scan(&sets); err != nil {
			return err
		}
		if p.Hosts > 0 || tokens > 0 || sets > 0 {
			return ErrProfileInUse
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM host_profile_versions WHERE profile_id = ?`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM host_profiles WHERE id = ?`, id); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "host_profile.delete", Target: profileTarget(id, p.Name),
			Before: map[string]any{"name": p.Name, "version": p.Version, "spec": specAudit(p.Spec)}})
	})
	if err == nil {
		s.changed(ctx)
	}
	return err
}

const versionQuery = `SELECT v.profile_id, v.version, v.spec, v.published_by, COALESCE(u.username, ''), v.published_at
	FROM host_profile_versions v LEFT JOIN users u ON u.id = v.published_by`

func scanVersion(c *config.Config, sc scanner) (Version, error) {
	var v Version
	var spec string
	err := sc.Scan(&v.ProfileID, &v.Version, &spec, &v.PublishedBy, &v.PublishedByName, &v.PublishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Version{}, ErrNotFound
	}
	if err != nil {
		return Version{}, err
	}
	v.Spec = config.HostProfileSpec(spec)
	v.Settings, v.Problems = resolve(c, v.Spec)
	return v, nil
}

// Versions returns the profile's versions, newest first.
func (s *Service) Versions(ctx context.Context, id string) ([]Version, error) {
	q := s.st.ReadDB()
	c := s.cfg()
	if _, err := getProfile(ctx, c, q, id); err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, versionQuery+` WHERE v.profile_id = ? ORDER BY v.version DESC`, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Version
	for rows.Next() {
		v, err := scanVersion(c, rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Version returns one version of the profile.
func (s *Service) Version(ctx context.Context, id string, version int) (Version, error) {
	q := s.st.ReadDB()
	c := s.cfg()
	if _, err := getProfile(ctx, c, q, id); err != nil {
		return Version{}, err
	}
	return scanVersion(c, q.QueryRowContext(ctx, versionQuery+` WHERE v.profile_id = ? AND v.version = ?`, id, version))
}
