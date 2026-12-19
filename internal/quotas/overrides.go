package quotas

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/josegonzalez/tidepool/internal/audit"
)

// Overrides returns every quota setting, by subject kind (users first),
// subject name and quota order. Settings of a user or group deleted
// since are left out.
func (s *Service) Overrides(ctx context.Context) ([]Override, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT o.subject_kind, o.subject_id, coalesce(u.username, g.name), o.quota,
		o.limit_value, o.action, o.updated_at FROM quotas o
		LEFT JOIN users u ON o.subject_kind = 'user' AND u.id = o.subject_id
		LEFT JOIN groups g ON o.subject_kind = 'group' AND g.id = o.subject_id
		WHERE u.id IS NOT NULL OR g.id IS NOT NULL`)
	if err != nil {
		return nil, fmt.Errorf("quotas: listing settings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Override
	for rows.Next() {
		var o Override
		var name, limit string
		if err := rows.Scan(&o.SubjectKind, &o.SubjectID, &o.SubjectName, &name, &limit, &o.Action, &o.UpdatedAt); err != nil {
			return nil, err
		}
		o.Quota = Name(name)
		v, err := ParseLimit(o.Quota, limit)
		if !o.Quota.Valid() || err != nil {
			continue
		}
		o.Limit = v
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sortOverrides(out)
	return out, nil
}

func sortOverrides(out []Override) {
	slices.SortFunc(out, func(a, b Override) int {
		return cmp.Or(-strings.Compare(a.SubjectKind, b.SubjectKind),
			strings.Compare(strings.ToLower(a.SubjectName), strings.ToLower(b.SubjectName)),
			strings.Compare(a.SubjectID, b.SubjectID), slices.Index(All, a.Quota)-slices.Index(All, b.Quota))
	})
}

// subjectName returns the name of the user or group, or ErrNotFound.
func subjectName(ctx context.Context, q Querier, kind, id string) (string, error) {
	var query string
	switch kind {
	case SubjectUser:
		query = `SELECT username FROM users WHERE id = ?`
	case SubjectGroup:
		query = `SELECT name FROM groups WHERE id = ?`
	default:
		return "", &InvalidError{Field: "subject_kind", Problem: "must be user or group"}
	}
	var name string
	err := q.QueryRowContext(ctx, query, id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return name, err
}

// ResolveSubject returns the id and name of the user or group ref names,
// by id or by name.
func (s *Service) ResolveSubject(ctx context.Context, kind, ref string) (string, string, error) {
	q := s.st.ReadDB()
	if name, err := subjectName(ctx, q, kind, ref); !errors.Is(err, ErrNotFound) {
		return ref, name, err
	}
	query := `SELECT id, username FROM users WHERE username = ?`
	if kind == SubjectGroup {
		query = `SELECT id, name FROM groups WHERE name = ?`
	}
	var id, name string
	err := q.QueryRowContext(ctx, query, ref).Scan(&id, &name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	return id, name, err
}

// check validates a setting and returns its parsed limit.
func check(n Name, limit, action string) (float64, error) {
	if !n.Valid() {
		return 0, &InvalidError{Field: "quota", Problem: "must be one of concurrent_vms, storage, vm_hours, cost, concurrent_jobs or job_hours"}
	}
	v, err := ParseLimit(n, limit)
	if err != nil {
		return 0, &InvalidError{Field: "limit", Problem: err.Error()}
	}
	switch action {
	case ActionWarn, ActionBlock, ActionStop:
	case "":
		if v != Unlimited {
			return 0, &InvalidError{Field: "action", Problem: "must be warn, block or stop for a limit"}
		}
	default:
		return 0, &InvalidError{Field: "action", Problem: "must be warn, block or stop"}
	}
	return v, nil
}

// view is a setting as the audit log keeps it.
func view(limit float64, n Name, action string) map[string]any {
	return map[string]any{"limit": FormatLimit(n, limit), "action": action}
}

// Set sets the quota n for the user or group: limit as the
// configuration file writes it, and the action, which may be empty only
// with an unlimited limit. Audited as quota.set.
func (s *Service) Set(ctx context.Context, kind, id string, n Name, limit, action string) (Override, error) {
	v, err := check(n, limit, action)
	if err != nil {
		return Override{}, err
	}
	o := Override{SubjectKind: kind, SubjectID: id, Quota: n, Limit: v, Action: action, UpdatedAt: s.clock.Now().UTC()}
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		name, err := subjectName(ctx, tx, kind, id)
		if err != nil {
			return err
		}
		o.SubjectName = name
		var before map[string]any
		var oldLimit, oldAction string
		err = tx.QueryRowContext(ctx, `SELECT limit_value, action FROM quotas WHERE subject_kind = ? AND subject_id = ? AND quota = ?`,
			kind, id, string(n)).Scan(&oldLimit, &oldAction)
		switch {
		case err == nil:
			before = map[string]any{"limit": oldLimit, "action": oldAction}
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO quotas (subject_kind, subject_id, quota, limit_value, action, updated_at)
			VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (subject_kind, subject_id, quota)
			DO UPDATE SET limit_value = excluded.limit_value, action = excluded.action, updated_at = excluded.updated_at`,
			kind, id, string(n), FormatLimit(n, v), action, o.UpdatedAt); err != nil {
			return err
		}
		e := audit.Entry{Action: "quota.set", Target: audit.Target{Type: kind, ID: id, Name: name}, After: view(v, n, action),
			Details: map[string]any{"quota": string(n)}}
		if before != nil {
			e.Before = before
		}
		return s.rec.RecordTx(ctx, tx, e)
	})
	if err != nil {
		return Override{}, err
	}
	return o, nil
}

// Unset removes the user's or group's setting of the quota n, so the
// defaults (or the user's groups) apply again. A setting that doesn't
// exist answers ErrNotFound. Audited as quota.unset.
func (s *Service) Unset(ctx context.Context, kind, id string, n Name) error {
	if !n.Valid() {
		return &InvalidError{Field: "quota", Problem: "must be one of concurrent_vms, storage, vm_hours, cost, concurrent_jobs or job_hours"}
	}
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		name, err := subjectName(ctx, tx, kind, id)
		if err != nil {
			return err
		}
		var limit, action string
		err = tx.QueryRowContext(ctx, `DELETE FROM quotas WHERE subject_kind = ? AND subject_id = ? AND quota = ?
			RETURNING limit_value, action`, kind, id, string(n)).Scan(&limit, &action)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "quota.unset", Target: audit.Target{Type: kind, ID: id, Name: name},
			Before: map[string]any{"limit": limit, "action": action}, Details: map[string]any{"quota": string(n)}})
	})
}
