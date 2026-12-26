package hosts

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// ErrAgentKeys means a key was pasted for a host whose agent reports its
// keys, which would replace it.
var ErrAgentKeys = errors.New("hosts: the host's agent reports its keys")

// keyStates fills in the hosts' KeyState.
func keyStates(ctx context.Context, q querier, hs []Host) error {
	if len(hs) == 0 {
		return nil
	}
	at := make(map[string]int, len(hs))
	args := []any{pki.KindHost}
	for i, h := range hs {
		at[h.ID] = i
		args = append(args, h.ID)
	}
	rows, err := q.QueryContext(ctx, `SELECT target_id, max(state = 'pinned'), max(state IN ('pending', 'changed')) FROM host_keys
		WHERE target_kind = ? AND target_id IN (?`+strings.Repeat(", ?", len(hs)-1)+`) GROUP BY target_id`, args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		var pinned, waits bool
		if err := rows.Scan(&id, &pinned, &waits); err != nil {
			return err
		}
		h := &hs[at[id]]
		switch {
		case pinned && waits:
			h.KeyState = hostkeys.StateChanged
		case pinned:
			h.KeyState = hostkeys.StatePinned
		case waits:
			h.KeyState = hostkeys.StatePending
		}
	}
	for i := range hs {
		hs[i].showHealth()
	}
	return rows.Err()
}

// PinKey pins a pasted SSH host key, or a known_hosts line, for a live
// agentless host (§7.11.7), audited as host_key.pin: beside the keys
// pinned already, or in their place with replace. It returns the key's
// fingerprint, or a *hostkeys.SharedError when other machines have the key
// and sharing doesn't confirm them. Only admins pin keys.
func (s *Service) PinKey(ctx context.Context, c Caller, id, key string, replace bool, sharing string) (string, error) {
	if !c.Admin {
		return "", ErrForbidden
	}
	var fp string
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		h, err := s.liveHost(ctx, tx, c, id)
		if err != nil {
			return err
		}
		if h.Mode != ModeAgentless {
			return ErrAgentKeys
		}
		pub, err := hostkeys.ParseHostKey(key, h.Address, h.Port)
		if err != nil {
			return invalid("host_key: " + strings.TrimPrefix(err.Error(), "hostkeys: "))
		}
		var also []hostkeys.Known
		if fp, also, err = s.keys.PinTx(ctx, tx, h.ID, pub, c.UserID, replace, sharing); err != nil {
			return err
		}
		d := map[string]any{"fingerprint": fp, "algorithm": pub.Type(), "replace": replace}
		hostkeys.SharedDetails(d, also)
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "host_key.pin", Target: hostTarget(h), Details: d})
	})
	return fp, err
}
