package hosts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// What the certificates for a host name (PRD §7.35.3). Every host trusts
// the same SSH CA, so one that names only a login is good for that login on
// all of them. A certificate therefore names the host too, and the host's
// sshd takes that name alone, by a setting its agent makes or its admin
// adds. Until that is there it takes the plain login, so the certificate
// then names both.

// Values of Host.CertNames.
const (
	// CertNamesHost is the host's own name alone.
	CertNamesHost = "host"
	// CertNamesLogin is the plain login besides it.
	CertNamesLogin = "login"
)

// CertPrefix is what comes before the login in the name of a certificate
// for the host with the id.
func CertPrefix(id string) string { return "tidepool:host:" + id + ":" }

// PrincipalsLines are the lines of sshd_config that have the host's sshd
// take certificates that name it, and no others.
func PrincipalsLines(id string) []string {
	return []string{"AuthorizedPrincipalsCommand /bin/echo " + CertPrefix(id) + "%u", "AuthorizedPrincipalsCommandUser nobody"}
}

// NamedOnly reports whether certificates for the host name it alone, as
// its admin says, or its agent on the tunnel that is open.
func (h Host) NamedOnly() bool {
	return h.CertNames == CertNamesHost || h.Mode == ModeAgent && h.NamesApplied
}

// CertPrincipals are the names of a certificate for the login on the host.
func (h Host) CertPrincipals(login string) []string {
	out := []string{CertPrefix(h.ID) + login}
	if !h.NamedOnly() {
		out = append(out, login)
	}
	return out
}

var (
	// ErrNamesBusy is that the host is being tried already.
	ErrNamesBusy = errors.New("hosts: the host is being tried already")
	// ErrNamesTry is that the host's sshd couldn't be asked, which says
	// nothing of whether it takes the host's name.
	ErrNamesTry = errors.New("hosts: the host's sshd couldn't be asked")
)

// NamesSilent is how long after its tunnel opened a host's agent has to say
// that sshd takes the host's name, before one that said so on an earlier
// tunnel counts as having lost it.
const NamesSilent = 10 * time.Minute

// TryNames has the host's sshd asked whether it takes a certificate that
// names the host alone for the login, as its agent asks once it made the
// setting. Certificates name the host alone from then on when it does, and
// the plain login too when it doesn't. An error leaves that as it was: the
// agent asks again.
func (s *Service) TryNames(ctx context.Context, id, login string) (bool, error) {
	if s.tryName == nil {
		return false, ErrNamesTry
	}
	h, err := getHost(ctx, s.st.ReadDB(), id)
	if err != nil {
		return false, err
	}
	if h.State != StateActive || h.Mode != ModeAgent {
		return false, ErrNotFound
	}
	s.namesMu.Lock()
	opened, busy := s.namesOpened[id], s.namesTrying[id]
	if !busy {
		s.namesTrying[id] = true
	}
	s.namesMu.Unlock()
	if busy {
		return false, ErrNamesBusy
	}
	defer func() {
		s.namesMu.Lock()
		delete(s.namesTrying, id)
		s.namesMu.Unlock()
	}()
	ok, err := s.tryName(ctx, h, login)
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrNamesTry, err)
	}
	problem := ""
	if !ok {
		problem = "sshd refused a certificate that names the host, for the login " + login
	}
	// Under the lock, so an agent that connects now, which may be another
	// release, isn't taken for the one that asked.
	s.namesMu.Lock()
	if s.namesOpened[id] != opened {
		s.namesMu.Unlock()
		return false, fmt.Errorf("%w: its agent connected again meanwhile", ErrNamesTry)
	}
	if err = s.keepNames(ctx, id, ok, problem); err == nil && ok {
		s.namesLogin[id] = login
	}
	s.namesMu.Unlock()
	if err != nil {
		return false, err
	}
	return ok, s.recordNames(ctx, id)
}

// NamesRefused looks into a login that the sshd of a host with an agent
// refused to a certificate naming the host alone: its admin may have
// changed sshd's settings since the agent looked. A login is refused for
// other reasons too, and users can have that happen, so sshd is asked again
// for the login it last took such a certificate for. Only when it refuses
// that one do certificates name the plain login too, until the agent has
// asked again; nothing here ends that they do. A host is asked namesChecks
// times at once and once more every namesCheckEvery.
func (s *Service) NamesRefused(ctx context.Context, id string) error {
	s.namesMu.Lock()
	login, busy := s.namesLogin[id], s.namesTrying[id]
	s.namesMu.Unlock()
	if login == "" || busy || s.tryName == nil {
		return nil
	}
	if ok, _ := s.nameChecks.Take(pki.Identity{Kind: pki.KindHost, ID: id}, s.clock.Now()); !ok {
		return nil
	}
	h, err := getHost(ctx, s.st.ReadDB(), id)
	if err != nil || h.State != StateActive || h.Mode != ModeAgent || !h.NamesApplied {
		return err
	}
	if ok, err := s.tryName(ctx, h, login); err != nil || ok {
		return err
	}
	return s.NamesLost(ctx, id, "sshd no longer takes a certificate that names the host, for the login "+login)
}

const (
	// namesChecks and namesCheckEvery bound NamesRefused.
	namesChecks     = 5
	namesCheckEvery = time.Minute
	// namesCalls and namesCallEvery bound what a host's agent says and asks
	// of its certificates (NamesCall): a plan takes three calls at most.
	namesCalls     = 30
	namesCallEvery = 10 * time.Second
)

// NamesCall takes one of the calls of a host's agent about its
// certificates from its budget, and returns how long until the next when
// there is none left. lost is set when the agent says that sshd doesn't take
// the host's name: that always goes through while certificates count on it.
func (s *Service) NamesCall(ctx context.Context, id string, lost bool) (bool, time.Duration, error) {
	ok, wait := s.nameCalls.Take(pki.Identity{Kind: pki.KindHost, ID: id}, s.clock.Now())
	if ok || !lost {
		return ok, wait, nil
	}
	h, err := getHost(ctx, s.st.ReadDB(), id)
	return h.NamesApplied, wait, err
}

// AgentCertPrefix is CertPrefix for the plan of the host's agent, or ""
// when the host's sshd isn't to take only certificates that name it, after
// which they name the plain login too. That is when an agentless host has
// the same SSH host key, which only an admin pins for one: it is then the
// same machine as far as anyone knows, registered twice, and its users would
// be refused. What another host's agent reports doesn't count. Until this
// host's agent has reported its keys nobody can tell.
func (s *Service) AgentCertPrefix(ctx context.Context, id string) (string, error) {
	var known bool
	var other string
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT count(*) > 0, coalesce(min(o.name), '') FROM host_keys k
		LEFT JOIN host_keys p ON p.target_kind = k.target_kind AND p.fingerprint = k.fingerprint AND p.target_id <> k.target_id AND p.state = ?
			AND p.target_id IN (SELECT id FROM hosts WHERE state = ? AND mode = ?)
		LEFT JOIN hosts o ON o.id = p.target_id
		WHERE k.target_kind = ? AND k.target_id = ? AND (k.state <> ? OR k.dismissed)`,
		hostkeys.StatePinned, StateActive, ModeAgentless, pki.KindHost, id, hostkeys.StateRetired).Scan(&known, &other)
	if err != nil {
		return "", fmt.Errorf("hosts: reading which hosts have the keys of %s: %w", id, err)
	}
	why := ""
	switch {
	case !known:
		why = "its agent hasn't reported its SSH host keys yet"
	case other != "":
		why = fmt.Sprintf("the agentless host %q has the same SSH host key, so it may be this machine too, and certificates for it would be refused; "+
			"deregister one of the two, or give this machine host keys of its own", other)
	default:
		return CertPrefix(id), nil
	}
	// Each plan comes here, so what is kept already isn't written again.
	h, err := getHost(ctx, s.st.ReadDB(), id)
	if err != nil || !h.NamesApplied && h.NamesError == reported(why) {
		return "", err
	}
	return "", s.NamesLost(ctx, id, why)
}

// NamesLost has certificates name the plain login too, as the host's agent
// says before it takes the setting out, or when it can't make it, and why.
func (s *Service) NamesLost(ctx context.Context, id, problem string) error {
	s.namesMu.Lock()
	err := s.keepNames(ctx, id, false, problem)
	s.namesMu.Unlock()
	if err != nil {
		return err
	}
	return s.recordNames(ctx, id)
}

func (s *Service) keepNames(ctx context.Context, id string, applied bool, problem string) error {
	res, err := s.st.DB().ExecContext(ctx, `UPDATE hosts SET names_applied = ?, names_error = ? WHERE id = ? AND state = ? AND mode = ?`,
		applied, reported(problem), id, StateActive, ModeAgent)
	if err != nil {
		return fmt.Errorf("hosts: keeping what certificates for %s name: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// recordNames audits that a host's sshd came to take certificates that name
// the host alone, or stopped to, when that isn't what was recorded last. An
// agent that says nothing any more, as an older one, counts as the latter
// after NamesSilent. A host gets trustReports of them at once and one more
// an hour; a later heartbeat records what the limit kept back.
func (s *Service) recordNames(ctx context.Context, id string) error {
	var applied, recorded bool
	var problem string
	var opened sql.NullTime
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT names_applied, names_recorded, names_error, names_opened_at FROM hosts
		WHERE id = ? AND state = ?`, id, StateActive).Scan(&applied, &recorded, &problem, &opened)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (applied == recorded ||
		!applied && problem == "" && s.clock.Now().Sub(opened.Time) < NamesSilent) {
		return nil
	}
	if err == nil {
		if ok, _ := s.nameReports.Take(pki.Identity{Kind: pki.KindHost, ID: id}, s.clock.Now()); !ok {
			return nil
		}
		err = s.st.Tx(ctx, func(tx *sql.Tx) error { return s.recordNamesTx(ctx, tx, id, applied) })
	}
	if err != nil {
		return fmt.Errorf("hosts: recording what certificates for %s name: %w", id, err)
	}
	return nil
}

func (s *Service) recordNamesTx(ctx context.Context, tx *sql.Tx, id string, applied bool) error {
	res, err := tx.ExecContext(ctx, `UPDATE hosts SET names_recorded = names_applied WHERE id = ? AND state = ?
		AND names_recorded <> names_applied AND names_applied = ?`, id, StateActive, applied)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	h, err := getHost(ctx, tx, id)
	if err != nil {
		return err
	}
	e := audit.Entry{Action: "host.names_applied", Target: hostTarget(h)}
	summary := "sshd takes only certificates made for this host"
	if !applied {
		why := h.NamesError
		if why == "" {
			why = "its agent no longer says that it does"
		}
		e.Action, e.Details = "host.names_lost", map[string]any{"error": why}
		summary = "sshd may take certificates made for other hosts again: " + why
	}
	if err := s.rec.RecordTx(ctx, tx, e); err != nil || s.feed == nil {
		return err
	}
	a, err := s.feed.RecordTx(ctx, tx, activity.Entry{Kind: activity.KindLifecycle, Action: e.Action, ActorName: "agent",
		TargetType: "host", TargetID: h.ID, TargetName: h.Name, Summary: summary})
	if err == nil {
		s.st.AfterCommit(tx, func() { s.feed.Publish(a) })
	}
	return err
}
