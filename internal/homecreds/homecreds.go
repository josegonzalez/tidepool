// Package homecreds keeps users' home credentials (PRD §7.9.6.1): the
// per-user secrets a network home's scripts need, such as a Kerberos
// keytab or a JuiceFS volume's metadata URL and password, which a
// template's home_network.credentials names. Admins set and unset them;
// nobody reads them back. Their values are sealed with the provider
// environment key, with the user's id and the credential's name as
// associated data, and go only into the plans and unmount requests of
// servers the user owns (internal/vms). The audit log names a
// credential, never its value, and so do logs and events.
//
// A user's offboarding (#61) deletes their credentials: the table's rows
// go with the user's row, and DeleteUserTx removes them before then.
package homecreds

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/templates"
)

// MaxValue is the most bytes a credential's value may hold.
const MaxValue = 64 << 10

// Errors.
var (
	// ErrUnknownUser means no user has the id.
	ErrUnknownUser = errors.New("homecreds: no user has this id")
	// ErrNotSet means the user has no credential of that name.
	ErrNotSet = errors.New("homecreds: the credential isn't set")
)

// InputError is a name or value that can't be stored.
type InputError struct {
	Field, Msg string
}

func (e *InputError) Error() string { return e.Field + " " + e.Msg }

// Info is what anyone is shown of a credential: never its value.
type Info struct {
	Name  string
	SetAt time.Time
	// SetBy is the name of the admin who set it, "" when unknown.
	SetBy string
}

// Options configures a Service.
type Options struct {
	Store    *store.Store
	Recorder *audit.Recorder
	// Key is the provider environment key (providers.LoadEnvKey).
	Key    []byte
	Clock  clock.Clock
	Logger *slog.Logger
	// Templates lists the templates, whose credentials' values Set
	// keeps within config.MaxHomeCredentialBytes; none are checked
	// when nil.
	Templates func(ctx context.Context) ([]templates.Template, error)
}

// Service keeps users' home credentials.
type Service struct {
	st        *store.Store
	rec       *audit.Recorder
	key       []byte
	clock     clock.Clock
	log       *slog.Logger
	templates func(ctx context.Context) ([]templates.Template, error)
}

// New returns a Service. A key of the wrong size panics.
func New(o Options) *Service {
	if len(o.Key) != providers.EnvKeySize {
		panic(fmt.Sprintf("homecreds: the key must be %d bytes", providers.EnvKeySize))
	}
	if o.Clock == nil {
		o.Clock = clock.New()
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Service{st: o.Store, rec: o.Recorder, key: o.Key, clock: o.Clock, log: o.Logger, templates: o.Templates}
}

// ad is a credential's associated data: its user and name.
func ad(userID, name string) string { return userID + "\x00" + name }

// CheckName checks a credential's name, as templates name them.
func CheckName(name string) error {
	if !config.HomeCredentialNameRE.MatchString(name) {
		return &InputError{Field: "name", Msg: "must be lowercase letters, digits and underscores, starting with a letter, at most 32 long"}
	}
	return nil
}

// List returns the user's credentials by name, without their values.
func (s *Service) List(ctx context.Context, userID string) ([]Info, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT name, set_at, coalesce(set_by, '') FROM home_credentials
		WHERE user_id = ? ORDER BY name`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Info{}
	for rows.Next() {
		var i Info
		if err := rows.Scan(&i.Name, &i.SetAt, &i.SetBy); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// username returns the user's name, or ErrUnknownUser.
func username(ctx context.Context, tx *sql.Tx, userID string) (string, error) {
	var name string
	err := tx.QueryRowContext(ctx, `SELECT username FROM users WHERE id = ?`, userID).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUnknownUser
	}
	return name, err
}

// Set stores the user's credential, replacing any value it had, and
// records it in the audit log by name.
func (s *Service) Set(ctx context.Context, userID, name string, value []byte) error {
	if err := CheckName(name); err != nil {
		return err
	}
	if len(value) == 0 || len(value) > MaxValue {
		return &InputError{Field: "value", Msg: fmt.Sprintf("must hold 1 to %d bytes", MaxValue)}
	}
	sealed := providers.Seal(s.key, ad(userID, name), value)
	actor := audit.ActorFrom(ctx)
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		user, err := username(ctx, tx, userID)
		if err != nil {
			return err
		}
		// The templates are read while the transaction holds the
		// database's write lock, so a template saved meanwhile is checked
		// against this value once it commits (templates' own check).
		var tpls []templates.Template
		if s.templates != nil {
			if tpls, err = s.templates(ctx); err != nil {
				return err
			}
		}
		if err := fits(ctx, tx, userID, name, len(value), tpls); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO home_credentials (user_id, name, value, set_at, set_by, size) VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (user_id, name) DO UPDATE SET value = excluded.value, set_at = excluded.set_at, set_by = excluded.set_by,
			size = excluded.size`,
			userID, name, sealed, s.clock.Now().UTC(), sql.NullString{String: actor.Name, Valid: actor.Name != ""}, len(value)); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "home_credential.set",
			Target: audit.Target{Type: "user", ID: userID, Name: user}, Details: map[string]any{"name": name}})
	})
}

// fits checks that the user's values of each template's credentials,
// with name's value of size bytes, stay within
// config.MaxHomeCredentialBytes.
func fits(ctx context.Context, tx *sql.Tx, userID, name string, size int, tpls []templates.Template) error {
	sizes := map[string]int{}
	rows, err := tx.QueryContext(ctx, `SELECT name, size FROM home_credentials WHERE user_id = ?`, userID)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var n string
		var sz int
		if err := rows.Scan(&n, &sz); err != nil {
			return err
		}
		sizes[n] = sz
	}
	if err := rows.Err(); err != nil {
		return err
	}
	sizes[name] = size
	for _, t := range tpls {
		names := t.Settings.HomeNetwork.Credentials
		if !slices.Contains(names, name) {
			continue
		}
		total := 0
		for _, n := range names {
			total += sizes[n]
		}
		if total > config.MaxHomeCredentialBytes {
			return &InputError{Field: "value", Msg: fmt.Sprintf("would make the user's credentials for template %s %d bytes, over its %d",
				t.Name, total, config.MaxHomeCredentialBytes)}
		}
	}
	return nil
}

// Unset removes the user's credential, or answers ErrNotSet, and records
// it in the audit log by name.
func (s *Service) Unset(ctx context.Context, userID, name string) error {
	if err := CheckName(name); err != nil {
		return err
	}
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		user, err := username(ctx, tx, userID)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM home_credentials WHERE user_id = ? AND name = ?`, userID, name)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotSet
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "home_credential.unset",
			Target: audit.Target{Type: "user", ID: userID, Name: user}, Details: map[string]any{"name": name}})
	})
}

// DeleteUserTx removes every credential of the user, inside tx, as the
// user's offboarding does (§7.26.2), and returns their names, nil for
// none.
func DeleteUserTx(ctx context.Context, tx *sql.Tx, userID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name FROM home_credentials WHERE user_id = ? ORDER BY name`, userID)
	if err != nil {
		return nil, err
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			_ = rows.Close()
			return nil, err
		}
		names = append(names, n)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return nil, nil
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM home_credentials WHERE user_id = ?`, userID)
	return names, err
}

// Values returns the user's credentials of the names, the ones set,
// for the agent of a server the user owns. One that doesn't open with
// the key, as when the key file was replaced, is left out, as though it
// weren't set, and logged by name.
func (s *Service) Values(ctx context.Context, userID string, names []string) (map[string][]byte, error) {
	out := map[string][]byte{}
	for _, name := range names {
		var sealed string
		err := s.st.ReadDB().QueryRowContext(ctx, `SELECT value FROM home_credentials WHERE user_id = ? AND name = ?`,
			userID, name).Scan(&sealed)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		v, err := providers.Open(s.key, ad(userID, name), sealed)
		if err != nil {
			s.log.Warn("homecreds: a home credential can't be opened with the environment key; set it again",
				slog.String("user", userID), slog.String("name", name))
			continue
		}
		out[name] = v
	}
	return out, nil
}

// Entry is a credential as admins see it on a user's page: a name a
// template names or the user has set, whether it is set and when, and
// the templates that name it.
type Entry struct {
	Info
	Set       bool
	Templates []string
}

// Overview returns the user's credentials by name: each one the
// templates' network homes name, and each one set, or ErrUnknownUser.
func (s *Service) Overview(ctx context.Context, userID string, tpls []templates.Template) ([]Entry, error) {
	var n int
	if err := s.st.ReadDB().QueryRowContext(ctx, `SELECT count(*) FROM users WHERE id = ?`, userID).Scan(&n); err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, ErrUnknownUser
	}
	set, err := s.List(ctx, userID)
	if err != nil {
		return nil, err
	}
	byName := map[string]*Entry{}
	for _, i := range set {
		byName[i.Name] = &Entry{Info: i, Set: true, Templates: []string{}}
	}
	for _, t := range tpls {
		if t.Settings.Home.Mode != "network" {
			continue
		}
		for _, name := range t.Settings.HomeNetwork.Credentials {
			e := byName[name]
			if e == nil {
				e = &Entry{Info: Info{Name: name}, Templates: []string{}}
				byName[name] = e
			}
			if !slices.Contains(e.Templates, t.Name) {
				e.Templates = append(e.Templates, t.Name)
			}
		}
	}
	out := make([]Entry, 0, len(byName))
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		out = append(out, *byName[name])
	}
	return out, nil
}
