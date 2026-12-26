package hosts

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// The values of Cleanup.State.
const (
	// CleanupPending is until the host's agent has said what it did.
	CleanupPending = "pending"
	CleanupDone    = "done"
	// CleanupPartial is a clean-up that left something.
	CleanupPartial = "partial"
)

// maxCleanupItems bounds each list of what an agent says it did.
const maxCleanupItems = 1000

// Cleanup is what the agent of a deregistered host undid on it (§7.35.11).
type Cleanup struct {
	// State is "" for a live host, one without an agent, and one
	// deregistered before agents cleaned up.
	State string
	// RemoveHomes says that the homes of the accounts the agent made go too.
	RemoveHomes bool
	// Removed and Left are what the agent said at At, in its words.
	Removed, Left []string
	At            time.Time
}

// scan reads the lists as they are stored.
func (c *Cleanup) scan(removed, left string, at sql.NullTime) error {
	c.At = at.Time
	return errors.Join(json.Unmarshal([]byte(removed), &c.Removed), json.Unmarshal([]byte(left), &c.Left))
}

// ErrRemoveHomes means that someone else than an admin would have homes
// removed.
var ErrRemoveHomes = errors.New("hosts: only admins remove homes")

// SharedError refuses to deregister a host whose machine is registered a
// second time, without an agent: what the agent undoes would end the logins
// there too.
type SharedError struct {
	// Names are those of the other hosts that the caller can see, and More
	// says that there are others.
	Names []string
	More  bool
	// host is the id of the host that was to be deregistered.
	host string
	// all are the ids and names of every one, for the audit log.
	all []map[string]string
}

// Code stands for these hosts, also those the caller can't see, and the
// host that was to go, so that a confirmation is for them alone
// (DeregisterOptions.OtherHostsSeen). It is made with the server's key, as
// whoever knows a host's id could otherwise tell that it is a hidden one.
func (e *SharedError) Code(key []byte) string {
	ids := make([]string, len(e.all))
	for i, h := range e.all {
		ids[i] = h["id"]
	}
	slices.Sort(ids)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(e.host + "\n" + strings.Join(ids, "\n")))
	return hex.EncodeToString(m.Sum(nil))
}

// seen reports whether o confirms these hosts by their code.
func (e *SharedError) seen(o DeregisterOptions) bool {
	return len(o.CodeKey) > 0 && hmac.Equal([]byte(o.OtherHostsSeen), []byte(e.Code(o.CodeKey)))
}

func (e *SharedError) Error() string {
	names := strings.Join(e.Names, ", ")
	switch {
	case names == "":
		names = "another host"
	case e.More:
		names += " and others"
	}
	return "the machine is also registered as " + names + ", which has the same SSH host key and no agent; " +
		"its agent takes the SSH CA out of sshd, so nobody could log in there either"
}

// sharedTx finds the hosts without an agent that the machine of h, which has
// one, is also registered as, nil for none.
func (s *Service) sharedTx(ctx context.Context, tx *sql.Tx, c Caller, h Host) (*SharedError, error) {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT o.id FROM host_keys k
		JOIN host_keys b ON b.fingerprint = k.fingerprint AND b.target_kind = k.target_kind AND b.state = ?3
		JOIN hosts o ON o.id = b.target_id AND o.deregistered_at IS NULL AND o.mode = ?4 AND o.id <> ?2
		WHERE k.target_kind = ?1 AND k.target_id = ?2 AND k.state <> ?5 ORDER BY o.name`,
		pki.KindHost, h.ID, hostkeys.StatePinned, ModeAgentless, hostkeys.StateRetired)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil || len(ids) == 0 {
		return nil, err
	}
	out := &SharedError{host: h.ID}
	for _, id := range ids {
		o, err := getHost(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		out.all = append(out.all, map[string]string{"id": o.ID, "name": o.Name})
		if c.sees(o) {
			out.Names = append(out.Names, o.Name)
		} else {
			out.More = true
		}
	}
	return out, nil
}

// CleanedUp answers the agent of the host with the id, which asks with a
// certificate valid from issued whether the host is deregistered, and keeps what it says it undid (did), the
// first time it does. It is audited as host.cleanup. gone is false for a
// host that is live, unknown, or was deregistered before agents cleaned up or
// before the certificate was issued, whose agent then undoes nothing.
func (s *Service) CleanedUp(ctx context.Context, id string, issued time.Time, did *enroll.Cleanup) (removeHomes, gone bool, err error) {
	h, err := getHost(ctx, s.st.ReadDB(), id)
	if errors.Is(err, ErrNotFound) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("hosts: reading the host %s: %w", id, err)
	}
	if h.State != StateDeregistered || h.Cleanup.State == "" || !issued.Before(h.DeregisteredAt) {
		return false, false, nil
	}
	if did == nil || h.Cleanup.State != CleanupPending {
		return h.Cleanup.RemoveHomes, true, nil
	}
	removed, left := saidItems(did.Removed), saidItems(did.Left)
	state := CleanupDone
	if len(left) > 0 {
		state = CleanupPartial
	}
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE hosts SET cleanup = ?, cleanup_removed = ?, cleanup_left = ?, cleanup_at = ?
			WHERE id = ? AND cleanup = ?`, state, jsonList(removed), jsonList(left), s.clock.Now().UTC(), id, CleanupPending)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		e := audit.Entry{Action: "host.cleanup", Actor: &audit.Actor{Kind: audit.KindAgent, ID: id, Name: "host:" + id}, Target: hostTarget(h),
			Details: map[string]any{"removed": removed, "left": left}}
		if len(left) > 0 {
			e.Outcome = audit.OutcomeFailure
		}
		return s.rec.RecordTx(ctx, tx, e)
	})
	if err != nil {
		return false, false, fmt.Errorf("hosts: keeping the clean-up of %s: %w", id, err)
	}
	return h.Cleanup.RemoveHomes, true, nil
}

// saidItems are an agent's words, bounded and printable.
func saidItems(items []string) []string {
	out := []string{}
	for _, it := range items[:min(len(items), maxCleanupItems)] {
		if it = strings.TrimSpace(reported(it)); it != "" {
			out = append(out, it)
		}
	}
	return out
}

func jsonList(items []string) string {
	b, _ := json.Marshal(items)
	return string(b)
}

// AccountsLeft are the logins of the accounts that the agent of a
// deregistered host made and hasn't said it removed.
func (s *Service) AccountsLeft(ctx context.Context, h Host) ([]string, error) {
	if h.Cleanup.State != CleanupPending {
		return nil, nil
	}
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT login FROM host_accounts WHERE host_id = ? AND made_at IS NOT NULL ORDER BY login`, h.ID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var login string
		if err := rows.Scan(&login); err != nil {
			return nil, err
		}
		out = append(out, login)
	}
	return out, rows.Err()
}
