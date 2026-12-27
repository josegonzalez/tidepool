package hosts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
)

// DirectSession is whose a direct session on a registered host is, by the
// lease its agent says it logged in with (PRD §7.35.4).
type DirectSession struct {
	HostName, UserID, Username, Login string
	// Since is when the lease was made.
	Since time.Time
	// Recording is the policy its sessions are recorded with.
	Recording string
	// Retention is how long the host's profile keeps recordings.
	Retention config.RetentionTimes
}

// DirectSession returns it for a lease of the live host, also for one that
// ended: an agent that couldn't reach the control server tells of its
// sessions later. It answers ErrNotFound for any other.
func (s *Service) DirectSession(ctx context.Context, hostID, lease string) (DirectSession, error) {
	var d DirectSession
	err := s.st.ReadTx(ctx, func(tx *sql.Tx) error {
		h, err := getHost(ctx, tx, hostID)
		if err != nil {
			return err
		}
		if h.State != StateActive {
			return ErrNotFound
		}
		err = tx.QueryRowContext(ctx, `SELECT l.user_id, coalesce(u.username, ''), l.login, l.created_at, l.recording FROM host_direct_leases l
			LEFT JOIN users u ON u.id = l.user_id WHERE l.id = ? AND l.host_id = ?`, lease, hostID).
			Scan(&d.UserID, &d.Username, &d.Login, &d.Since, &d.Recording)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		p, err := s.hostProfile(ctx, tx, h)
		// Settings that don't validate keep recordings as long as the
		// configuration does.
		d.HostName, d.Retention = h.Name, p.Settings.RecordingRetention
		return err
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		err = fmt.Errorf("hosts: reading whose the lease %s of %s is: %w", lease, hostID, err)
	}
	return d, err
}

// DirectOpened is called once the control server keeps a session of the
// lease. An agent that was away may tell of one whose user lost the access
// since: its agent is told of that again, and one that only expired is looked
// at from now on.
func (s *Service) DirectOpened(ctx context.Context, hostID, lease string) error {
	_, err := s.st.DB().ExecContext(ctx, `UPDATE hosts SET direct_revision = direct_revision + 1 WHERE id = ?
		AND EXISTS (SELECT 1 FROM host_direct_leases l WHERE l.id = ? AND l.host_id = hosts.id AND l.ended_at IS NOT NULL)`, hostID, lease)
	s.CheckDirect()
	if err != nil {
		return fmt.Errorf("hosts: noting a direct session of %s: %w", hostID, err)
	}
	return nil
}
