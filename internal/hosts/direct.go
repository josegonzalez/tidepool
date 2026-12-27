package hosts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/hosts/directname"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// Direct logins to a registered host (PRD §7.35.4): with direct_allowed a
// user may log in past the gateway, at the address an admin gave, with a
// certificate for a key of theirs. A certificate names the host, the login
// and a lease, which stands for the user's access as that login with that
// key. The host's agent has sshd let in only the leases there are, so ending
// one ends its certificates, however long they are valid.

// Why a host takes no direct logins (Direct.Reason).
const (
	// DirectOff is a control server without direct logins.
	DirectOff = "off"
	// DirectProfile is a profile without direct_allowed, or with problems.
	DirectProfile = "gateway_only"
	// DirectAgentless is a host without an agent to let them in.
	DirectAgentless = "agentless"
	// DirectNoAddress is one whose direct address no admin set.
	DirectNoAddress = "no_address"
	// DirectNoHostKey is one without a pinned host key, which the user's
	// client couldn't check.
	DirectNoHostKey = "no_host_key"
	// DirectWaiting is one whose agent hasn't said that sshd lets them in:
	// it is about to, isn't connected or is older than direct logins.
	DirectWaiting = "waiting"
	// DirectFailed is one whose agent said why sshd doesn't.
	DirectFailed = "failed"
)

// Direct is whether a host takes direct logins, and why not.
type Direct struct {
	// Reason is empty when it does. Error is the agent's, for admins only.
	Reason, Error string
}

const (
	// directPerUser bounds a user's leases on a host, one for each login
	// and key.
	directPerUser = 32
	// directKept is how long an ended lease is kept, to tell whose a
	// session opened with it is.
	directKept = 30 * 24 * time.Hour
	// directEndedFor is how long an agent is told of a lease that ended
	// without a session the control server knows of.
	directEndedFor = 10 * time.Minute
	// directEvery is how often RunDirect looks at every lease, besides when
	// it is told that something changed.
	directEvery = time.Minute
	// directAgentTimeout bounds giving a host's agent its leases.
	directAgentTimeout = 15 * time.Second
	// directCerts and directCertEvery bound the certificates a user asks
	// for: enough for a tool that logs in to hundreds of hosts at once.
	directCerts     = 300
	directCertEvery = 2 * time.Second
	// directReports and directReportEvery bound what an agent says of them.
	directReports     = 30
	directReportEvery = 10 * time.Second
)

var (
	// ErrDirectLogin means the user may not log in as that, at least not
	// directly.
	ErrDirectLogin = errors.New("hosts: not a login the user may use directly")
	// ErrDirectGlass means that the login depends on break-glass access.
	ErrDirectGlass = errors.New("hosts: break-glass access goes through the gateway")
	// ErrDirectKey means that the key isn't one the user registered.
	ErrDirectKey = errors.New("hosts: not a key of the user's")
	// ErrDirectLimit means that there are too many leases.
	ErrDirectLimit = errors.New("hosts: too many direct logins")
	// ErrDirectRoot means that the login has root's uid, and that the host's
	// sshd lets that in for no shell.
	ErrDirectRoot = errors.New("hosts: the host's sshd lets root in for no shell")
	// ErrDirectAgent means that the host's agent didn't put the lease in
	// place.
	ErrDirectAgent = errors.New("hosts: the host's agent didn't let in the direct login")
)

// DirectUnavailableError is a host that takes no direct logins.
type DirectUnavailableError struct{ Reason string }

func (e *DirectUnavailableError) Error() string {
	return "hosts: the host takes no direct logins: " + e.Reason
}

// DirectAccountError is a user's own account that the host's agent couldn't
// make, in words for the user.
type DirectAccountError struct{ Message string }

func (e *DirectAccountError) Error() string { return "hosts: making the user's account: " + e.Message }

// DirectRateError is a user who asked for too many certificates.
type DirectRateError struct{ Wait time.Duration }

func (e *DirectRateError) Error() string { return "hosts: too many certificates for direct logins" }

// DirectOptions are what direct logins need. Without them no host takes any.
type DirectOptions struct {
	// Sign signs the users' certificates: *pki.PKI's SignUserCert.
	Sign func(pki.UserCertRequest) (*ssh.Certificate, error)
	// Agent gives the host's agent its leases, and returns the logins that
	// its sshd lets in for no shell (tunnel.DirectAgent).
	Agent func(ctx context.Context, hostID string, d tunnel.DirectSet) (refused []string, err error)
	// Online reports whether the host's agent has its tunnel open.
	Online func(hostID string) bool
	// Account has the host's agent make the user's own account there, as
	// the gateway does before a login: a *DirectAccountError when it can't
	// be.
	Account func(ctx context.Context, userID string, h Host, login string) error
}

// EnableDirect turns direct logins on. Call it before serving.
func (s *Service) EnableDirect(o DirectOptions) { s.direct = &o }

// DirectEnabled reports whether EnableDirect was called.
func (s *Service) DirectEnabled() bool { return s.direct != nil }

// directWanted says why the host isn't to take direct logins, going by what
// admins set, "" when it is.
func directWanted(h Host, p Profile) string {
	switch {
	case h.Mode != ModeAgent:
		return DirectAgentless
	case len(p.Problems) > 0 || p.Settings.Enforcement != EnforceDirectAllowed:
		return DirectProfile
	case h.DirectAddress == "":
		return DirectNoAddress
	}
	return ""
}

// directOf is whether the host with the pinned keys takes direct logins now.
func (s *Service) directOf(h Host, p Profile, keys []string) Direct {
	why := directWanted(h, p)
	switch {
	case why != "":
		return Direct{Reason: why}
	case len(keys) == 0:
		return Direct{Reason: DirectNoHostKey}
	case h.DirectError != "":
		return Direct{Reason: DirectFailed, Error: h.DirectError}
	case !h.DirectReady || s.direct == nil || !s.direct.Online(h.ID):
		return Direct{Reason: DirectWaiting}
	}
	return Direct{}
}

// directLease is a row of host_direct_leases that hasn't ended.
type directLease struct {
	id, host, user, login, fingerprint string
	forwarding                         bool
	// sudo says that the login came with it, grant is the one that gave it,
	// "" for none, and recording how the sessions are recorded.
	sudo             bool
	grant, recording string
	expires          time.Time
}

const leaseQuery = `SELECT id, host_id, user_id, login, fingerprint, agent_forwarding, sudo, login_grant, recording, expires_at
	FROM host_direct_leases l WHERE ended_at IS NULL`

// leaseOpen is that a session logged in with the lease and hasn't ended, as
// far as the host's agent has said.
const leaseOpen = `EXISTS (SELECT 1 FROM sessions WHERE direct_lease = l.id AND sessions.ended_at IS NULL)`

func directLeases(ctx context.Context, q querier, where string, args ...any) ([]directLease, error) {
	rows, err := q.QueryContext(ctx, leaseQuery+where+` ORDER BY created_at, id`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []directLease
	for rows.Next() {
		var l directLease
		if err := rows.Scan(&l.id, &l.host, &l.user, &l.login, &l.fingerprint, &l.forwarding, &l.sudo, &l.grant, &l.recording, &l.expires); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// directAccess is what a user may do directly on a host now.
type directAccess struct {
	Access
	profile Profile
	keys    []string
	// forwarding is whether they may forward their SSH agent.
	forwarding bool
	// registered are the fingerprints of their keys.
	registered map[string]bool
}

// directCaller is the user with the id as they are now, with no id when they
// are gone or disabled.
func (s *Service) directCaller(ctx context.Context, userID string) (Caller, error) {
	c, ok, err := s.creator(ctx, userID)
	if err != nil {
		return Caller{}, fmt.Errorf("hosts: reading the access of user %s: %w", userID, err)
	}
	if !ok {
		return Caller{}, nil
	}
	return c, nil
}

// directAccess reads it in tx, ErrNotFound for whoever is gone or can't see
// the host.
func (s *Service) directAccess(ctx context.Context, tx *sql.Tx, c Caller, hostID string) (directAccess, error) {
	if c.UserID == "" {
		return directAccess{}, ErrNotFound
	}
	h, err := getHost(ctx, tx, hostID)
	if err != nil {
		return directAccess{}, err
	}
	if h.State != StateActive || !c.sees(h) {
		return directAccess{}, ErrNotFound
	}
	d := directAccess{forwarding: c.Perms.AgentForwarding, registered: map[string]bool{}}
	if d.profile, err = s.hostProfile(ctx, tx, h); err != nil {
		return directAccess{}, err
	}
	made, err := madeLogins(ctx, tx, h.ID)
	if err != nil {
		return directAccess{}, err
	}
	grants, err := grantsFor(ctx, tx, c.UserID, h)
	if err != nil {
		return directAccess{}, err
	}
	if d.keys, _, err = pinnedKeys(ctx, tx, h.ID); err != nil {
		return directAccess{}, err
	}
	d.Access = accessOf(c, h, d.profile, made, grants, s.clock.Now())
	rows, err := tx.QueryContext(ctx, `SELECT fingerprint FROM ssh_keys WHERE user_id = ?`, c.UserID)
	if err != nil {
		return directAccess{}, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var f string
		if err := rows.Scan(&f); err != nil {
			return directAccess{}, err
		}
		d.registered[f] = true
	}
	return d, rows.Err()
}

// allows returns why the user can't log in directly as login with the key,
// nil when they can. Whether sshd is ready for it doesn't count.
func (d directAccess) allows(login, fingerprint string) error {
	if why := directWanted(d.Host, d.profile); why != "" {
		return &DirectUnavailableError{Reason: why}
	}
	switch {
	case !permissions.ValidLogin(login) || !d.Allows(login):
		return ErrDirectLogin
	case d.Glass(login):
		return ErrDirectGlass
	case !d.registered[fingerprint]:
		return ErrDirectKey
	}
	return nil
}

// DirectCert is a certificate for direct logins to a host.
type DirectCert struct {
	Host  Host
	Login string
	// Certificate is in authorized_keys form.
	Certificate string
	ExpiresAt   time.Time
	// HostKeys are the host's pinned keys, one of which it must present.
	HostKeys        []string
	AgentForwarding bool
}

// DirectCertificate signs a certificate for the user's registered key key, to
// log in to the host as login past the gateway, once the host's agent has
// sshd let it in. It is audited as host.direct.certificate.
func (s *Service) DirectCertificate(ctx context.Context, userID, hostID, login string, key ssh.PublicKey) (DirectCert, error) {
	if s.direct == nil {
		return DirectCert{}, &DirectUnavailableError{Reason: DirectOff}
	}
	if ok, wait := s.directCerts.Take(pki.Identity{Kind: "user", ID: userID}, s.clock.Now()); !ok {
		return DirectCert{}, &DirectRateError{Wait: wait}
	}
	fp := ssh.FingerprintSHA256(key)
	c, err := s.directCaller(ctx, userID)
	if err != nil {
		return DirectCert{}, err
	}
	var d directAccess
	err = s.st.ReadTx(ctx, func(tx *sql.Tx) (err error) {
		d, err = s.mayDirect(ctx, tx, c, hostID, login, fp)
		return err
	})
	if err != nil {
		return DirectCert{}, err
	}
	if d.IsOwn(login) {
		// The account is there, with the sudo it is to have, before anybody
		// can log in to it.
		if err := s.direct.Account(ctx, userID, d.Host, login); err != nil {
			return DirectCert{}, err
		}
	}
	// What the user may do is read again as the lease is made: whatever
	// takes it away later finds the lease to end.
	var l directLease
	err = s.st.Tx(ctx, func(tx *sql.Tx) (err error) {
		if c, err = s.directCaller(ctx, userID); err != nil {
			return err
		}
		if d, err = s.mayDirect(ctx, tx, c, hostID, login, fp); err != nil {
			return err
		}
		// One that lost something since isn't to go on with less.
		if err = s.endLeases(ctx, tx, userID, hostID); err != nil {
			return err
		}
		l, err = s.leaseTx(ctx, tx, d, directLease{host: hostID, user: userID, login: login, fingerprint: fp})
		return err
	})
	if err != nil {
		return DirectCert{}, err
	}
	actx, cancel := context.WithTimeout(ctx, directAgentTimeout)
	defer cancel()
	refused, err := s.pushDirect(actx, hostID)
	if err != nil {
		return DirectCert{}, fmt.Errorf("%w: %w", ErrDirectAgent, err)
	}
	if slices.Contains(refused, login) {
		// Asked for again, it is a new lease, which the agent looks at anew.
		if err := s.st.Tx(ctx, func(tx *sql.Tx) error {
			if err := s.recordEnd(ctx, tx, d.Host, l, ErrDirectRoot); err != nil {
				return err
			}
			return bumpDirect(ctx, tx, hostID)
		}); err != nil {
			return DirectCert{}, err
		}
		s.CheckDirect()
		return DirectCert{}, ErrDirectRoot
	}
	name, err := directname.Principal(hostID, login, l.id)
	if err != nil {
		return DirectCert{}, err
	}
	// No forwarding of ports, and what the host's own line for the lease
	// doesn't allow either.
	ext := map[string]string{"permit-pty": ""}
	if l.forwarding {
		ext["permit-agent-forwarding"] = ""
	}
	cert, err := s.direct.Sign(pki.UserCertRequest{Key: key, Principal: name, KeyID: "tidepool:direct:" + userID + ":" + l.id, Until: l.expires, Extensions: ext})
	if err != nil {
		return DirectCert{}, err
	}
	out := DirectCert{Host: d.Host, Login: login, HostKeys: d.keys, AgentForwarding: l.forwarding,
		ExpiresAt:   time.Unix(int64(cert.ValidBefore), 0).UTC(), //nolint:gosec // SignUserCert's time
		Certificate: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))}
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		// One that ended meanwhile is refused by the host already.
		live, err := directLeases(ctx, tx, ` AND id = ?`, l.id)
		if err != nil {
			return err
		}
		if len(live) == 0 {
			return ErrDirectLogin
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "host.direct.certificate", Target: hostTarget(d.Host),
			Details: map[string]any{"lease": l.id, "login": login, "fingerprint": fp, "serial": fmt.Sprint(cert.Serial),
				"expires_at": out.ExpiresAt.Format(time.RFC3339)}})
	})
	if err != nil {
		return DirectCert{}, err
	}
	return out, nil
}

// mayDirect is directAccess for a caller who may log in to the host directly
// as login with the key now, or the reason why they can't.
func (s *Service) mayDirect(ctx context.Context, tx *sql.Tx, c Caller, hostID, login, fingerprint string) (directAccess, error) {
	d, err := s.directAccess(ctx, tx, c, hostID)
	if err == nil {
		err = d.allows(login, fingerprint)
	}
	if err != nil {
		return directAccess{}, err
	}
	if v := s.directOf(d.Host, d.profile, d.keys); v.Reason != "" {
		return directAccess{}, &DirectUnavailableError{Reason: v.Reason}
	}
	return d, nil
}

// leaseTx makes the lease l, or has the one there is last longer. It lasts as
// long as a certificate made now, and no longer than a grant the login needs.
// One that expired is used again, as its certificates are over.
func (s *Service) leaseTx(ctx context.Context, tx *sql.Tx, d directAccess, l directLease) (directLease, error) {
	now := s.clock.Now().UTC()
	l.forwarding, l.sudo, l.recording = d.forwarding, d.IsOwn(l.login) && d.Sudo, d.Recording(l.login)
	l.grant, _ = d.Grants(l.login)
	l.expires = now.Add(pki.UserCertLifetime)
	if ends, ok := d.Ends(l.login, l.sudo); ok {
		l.expires = minTime(l.expires, ends.UTC())
	}
	if !l.expires.After(now) {
		return directLease{}, ErrDirectLogin
	}
	all, err := directLeases(ctx, tx, ` AND host_id = ?`, l.host)
	if err != nil {
		return directLease{}, err
	}
	live, his := 0, 0
	var old directLease
	for _, o := range all {
		if o.user == l.user && o.login == l.login && o.fingerprint == l.fingerprint {
			old = o
			continue
		}
		if !o.expires.After(now) {
			continue
		}
		live++
		if o.user == l.user {
			his++
		}
	}
	if !old.expires.After(now) && (live >= tunnel.MaxDirectLogins || his >= directPerUser) {
		return directLease{}, ErrDirectLimit
	}
	if old.id == "" {
		l.id = newID()
		if _, err := tx.ExecContext(ctx, `INSERT INTO host_direct_leases (id, host_id, user_id, login, fingerprint, agent_forwarding, sudo, login_grant,
			recording, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, l.id, l.host, l.user, l.login, l.fingerprint, l.forwarding,
			l.sudo, l.grant, l.recording, now, l.expires); err != nil {
			return directLease{}, err
		}
		return l, bumpDirect(ctx, tx, l.host)
	}
	l.id = old.id
	if _, err := tx.ExecContext(ctx, `UPDATE host_direct_leases SET expires_at = ?, agent_forwarding = ?, sudo = ?, login_grant = ?, recording = ?
		WHERE id = ?`, l.expires, l.forwarding, l.sudo, l.grant, l.recording, l.id); err != nil {
		return directLease{}, err
	}
	if old.expires.After(now) && old.forwarding == l.forwarding && old.recording == l.recording {
		return l, nil
	}
	return l, bumpDirect(ctx, tx, l.host)
}

func bumpDirect(ctx context.Context, tx *sql.Tx, hostID string) error {
	_, err := tx.ExecContext(ctx, `UPDATE hosts SET direct_revision = direct_revision + 1 WHERE id = ?`, hostID)
	return err
}

// DirectPlan is what the host's agent is told of direct logins with its
// plan: whether sshd is to let them in, and those there are. ok is false
// while they are off altogether.
func (s *Service) DirectPlan(ctx context.Context, id string) (set tunnel.DirectSet, on, ok bool, err error) {
	set.Logins = []tunnel.DirectLogin{}
	if s.direct == nil {
		return set, false, false, nil
	}
	err = s.st.ReadTx(ctx, func(tx *sql.Tx) error {
		h, err := getHost(ctx, tx, id)
		if err != nil {
			return err
		}
		p, err := s.hostProfile(ctx, tx, h)
		if err != nil {
			return err
		}
		on = h.State == StateActive && directWanted(h, p) == ""
		if set, err = s.directSet(ctx, tx, id); !on {
			// The sessions of those that ended are still to end.
			set.Logins = []tunnel.DirectLogin{}
		}
		return err
	})
	if err != nil {
		return set, false, false, fmt.Errorf("hosts: reading the direct logins of %s: %w", id, err)
	}
	return set, on, true, nil
}

// directSet is the host's leases now.
func (s *Service) directSet(ctx context.Context, q querier, id string) (tunnel.DirectSet, error) {
	d := tunnel.DirectSet{Logins: []tunnel.DirectLogin{}}
	// The revision first: leases that come after it bring another.
	if err := q.QueryRowContext(ctx, `SELECT direct_revision FROM hosts WHERE id = ?`, id).Scan(&d.Revision); err != nil {
		return d, err
	}
	now := s.clock.Now().UTC()
	ls, err := directLeases(ctx, q, ` AND host_id = ? AND expires_at > ?`, id, now)
	if err != nil {
		return d, err
	}
	for _, l := range ls {
		d.Logins = append(d.Logins, tunnel.DirectLogin{Lease: l.id, Login: l.login, AgentForwarding: l.forwarding, Recording: l.recording})
	}
	// Those that just ended may have sessions the agent hasn't told of. One
	// it tells of later is given again (DirectOpened).
	rows, err := q.QueryContext(ctx, `SELECT id FROM host_direct_leases l WHERE host_id = ? AND ended_at IS NOT NULL AND (ended_at > ? OR `+leaseOpen+`)
		ORDER BY ended_at DESC LIMIT ?`, id, now.Add(-directEndedFor), tunnel.MaxDirectEnded)
	if err != nil {
		return d, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var lease string
		if err := rows.Scan(&lease); err != nil {
			return d, err
		}
		d.Ended = append(d.Ended, lease)
	}
	return d, rows.Err()
}

// DirectReported keeps whether a host's agent has sshd let in the direct
// logins, and what keeps it from that. ok is false when the agent says so too
// often.
func (s *Service) DirectReported(ctx context.Context, id string, ready bool, problem string) (ok bool, wait time.Duration, err error) {
	if ok, wait := s.directReports.Take(pki.Identity{Kind: pki.KindHost, ID: id}, s.clock.Now()); !ok {
		return false, wait, nil
	}
	res, err := s.st.DB().ExecContext(ctx, `UPDATE hosts SET direct_ready = ?, direct_error = ? WHERE id = ? AND state = ? AND mode = ?`,
		ready && problem == "", reported(problem), id, StateActive, ModeAgent)
	if err != nil {
		return false, 0, fmt.Errorf("hosts: keeping what %s says of direct logins: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, 0, ErrNotFound
	}
	// What ended since the agent read its plan.
	s.CheckDirect()
	return true, 0, nil
}

// directPushes are the lists given to the hosts' agents.
type directPushes struct {
	mu sync.Mutex
	// busy has a channel for each host whose agent is being given one,
	// closed once that is over, given the revision each took last, and
	// opened how often it connected.
	busy   map[string]chan struct{}
	given  map[string]directGiven
	opened map[string]int
}

// directGiven is a list that a host's agent took: its revision, and the logins
// its sshd lets in for no shell.
type directGiven struct {
	revision int64
	refused  []string
}

// forget has the host's agent be given its list again: it is another one, or
// connected again.
func (p *directPushes) forget(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.given, id)
	p.opened[id]++
}

// pushDirect gives the host's agent its leases as they are now, unless it has
// them, and returns the logins the agent can't let in. One at a time, so a
// list read earlier never comes later.
func (s *Service) pushDirect(ctx context.Context, id string) (refused []string, err error) {
	p := &s.directPushes
	done := make(chan struct{})
	for {
		p.mu.Lock()
		other, busy := p.busy[id]
		if !busy {
			p.busy[id] = done
		}
		p.mu.Unlock()
		if !busy {
			break
		}
		select {
		case <-other:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	defer func() {
		p.mu.Lock()
		delete(p.busy, id)
		p.mu.Unlock()
		close(done)
	}()
	d, err := s.directSet(ctx, s.st.ReadDB(), id)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	last, given := p.given[id]
	opened := p.opened[id]
	// Until this is over nobody knows which the agent has.
	delete(p.given, id)
	p.mu.Unlock()
	if !given || last.revision != d.Revision {
		if last.refused, err = s.direct.Agent(ctx, id, d); err != nil {
			return nil, err
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	// One that connected again meanwhile may put an older list in place.
	if p.opened[id] == opened {
		p.given[id] = directGiven{revision: d.Revision, refused: last.refused}
	}
	return last.refused, nil
}

// CheckDirect has RunDirect look at every lease soon: what users may do, or a
// host, has changed.
func (s *Service) CheckDirect() {
	select {
	case s.directKick <- struct{}{}:
	default:
	}
}

// RunDirect ends the leases whose user may no longer log in to the host with
// them, and gives the hosts' agents those there are, each minute and when
// CheckDirect says so, until ctx ends.
func (s *Service) RunDirect(ctx context.Context) {
	if s.direct == nil {
		return
	}
	t := s.clock.NewTicker(directEvery)
	defer t.Stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		if err := s.EndDirect(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("hosts: ending direct logins", slog.String("error", err.Error()))
		}
		ids, err := s.directDue(ctx)
		if err != nil && ctx.Err() == nil {
			s.log.Error("hosts: reading which hosts' direct logins changed", slog.String("error", err.Error()))
		}
		for _, id := range ids {
			// A host whose agent is slow keeps no other's from ending.
			wg.Go(func() {
				actx, cancel := context.WithTimeout(ctx, directAgentTimeout)
				defer cancel()
				switch _, err := s.pushDirect(actx, id); {
				case err == nil:
					s.CheckDirect()
				case ctx.Err() == nil:
					s.log.Warn("hosts: giving a host's agent its direct logins failed; trying again within a minute",
						slog.String("host", id), slog.String("error", err.Error()))
				}
			})
		}
		select {
		case <-ctx.Done():
			return
		case <-s.directKick:
		case <-t.C():
		}
	}
}

// directDue are the hosts whose agents are ready for direct logins and don't
// have the leases as they are now, but for those being given them.
func (s *Service) directDue(ctx context.Context) ([]string, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT id, direct_revision FROM hosts WHERE state = ? AND direct_ready AND direct_revision > 0`, StateActive)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	s.directPushes.mu.Lock()
	defer s.directPushes.mu.Unlock()
	var out []string
	for rows.Next() {
		var id string
		var rev int64
		if err := rows.Scan(&id, &rev); err != nil {
			return nil, err
		}
		last, given := s.directPushes.given[id]
		if _, busy := s.directPushes.busy[id]; !busy && (!given || last.revision != rev) && s.direct.Online(id) {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

// EndDirect ends the leases whose user may no longer log in to the host as
// they did, which is audited as host.direct.end, and with them their open
// sessions. One that expired is looked at for as long as it has any.
func (s *Service) EndDirect(ctx context.Context) error {
	now := s.clock.Now().UTC()
	all, err := directLeases(ctx, s.st.ReadDB(), ` AND (expires_at > ? OR `+leaseOpen+`)`, now)
	if err != nil {
		return err
	}
	type on struct{ host, user string }
	by := map[on][]directLease{}
	for _, l := range all {
		by[on{l.host, l.user}] = append(by[on{l.host, l.user}], l)
	}
	var failed error
	for at := range maps.Keys(by) {
		// Read without a write, as most of them stay.
		var changes []leaseChange
		c, err := s.directCaller(ctx, at.user)
		if err == nil {
			err = s.st.ReadTx(ctx, func(tx *sql.Tx) (err error) {
				changes, err = s.leaseChanges(ctx, tx, c, at.host, by[at])
				return err
			})
		}
		if err == nil && len(changes) > 0 {
			err = s.st.Tx(ctx, func(tx *sql.Tx) error { return s.endLeases(ctx, tx, at.user, at.host) })
		}
		if err != nil {
			// One that can't be read keeps no other from ending.
			failed = errors.Join(failed, fmt.Errorf("hosts: checking the direct logins of %s to %s: %w", at.user, at.host, err))
		}
	}
	_, err = s.st.DB().ExecContext(ctx, `DELETE FROM host_direct_leases AS l WHERE coalesce(ended_at, expires_at) < ? AND NOT `+leaseOpen, now.Add(-directKept))
	return errors.Join(failed, err)
}

// leaseChange is a lease that ends, and why, or that lets nobody in any more
// while its open sessions go on, or whose sessions are to be recorded
// otherwise.
type leaseChange struct {
	directLease
	why     string
	expires bool
	// policy is the new recording policy of one that doesn't end.
	policy string
}

// leaseChanges are those of a user's leases on a host that they may no longer
// use, or not with all it came with: a session that has a forwarded SSH agent
// or sudo keeps it until it ends.
func (s *Service) leaseChanges(ctx context.Context, tx *sql.Tx, c Caller, hostID string, ls []directLease) ([]leaseChange, error) {
	d, gone := s.directAccess(ctx, tx, c, hostID)
	if gone != nil && !errors.Is(gone, ErrNotFound) {
		return nil, gone
	}
	now := s.clock.Now()
	var out []leaseChange
	for _, l := range ls {
		if gone != nil {
			out = append(out, leaseChange{directLease: l, why: "the host, or the user's access to it, is gone"})
			continue
		}
		err := d.allows(l.login, l.fingerprint)
		// After a grant that ended by itself the profile may let the open
		// sessions go on, as the gateway's do.
		goesOn := errors.Is(err, ErrDirectLogin) && d.registered[l.fingerprint] && d.Continues(l.grant, l.login)
		switch {
		case err != nil && !goesOn:
			out = append(out, leaseChange{directLease: l, why: strings.TrimPrefix(err.Error(), "hosts: ")})
		case l.sudo && (!d.IsOwn(l.login) || !d.Sudo):
			out = append(out, leaseChange{directLease: l, why: "the user no longer has sudo"})
		case l.forwarding && !d.forwarding:
			out = append(out, leaseChange{directLease: l, why: "the user may no longer forward their SSH agent"})
		case goesOn && l.expires.After(now):
			// The grant ended before the lease was to, as when an admin
			// makes the profile's longest shorter.
			out = append(out, leaseChange{directLease: l, expires: true})
		case !goesOn && d.Recording(l.login) != l.recording:
			out = append(out, leaseChange{directLease: l, policy: d.Recording(l.login)})
		}
	}
	return out, nil
}

// endLeases makes the changes of the user's leases on the host, going by what
// holds in tx.
func (s *Service) endLeases(ctx context.Context, tx *sql.Tx, userID, hostID string) error {
	now := s.clock.Now().UTC()
	ls, err := directLeases(ctx, tx, ` AND host_id = ? AND user_id = ? AND (expires_at > ? OR `+leaseOpen+`)`, hostID, userID, now)
	if err != nil || len(ls) == 0 {
		return err
	}
	c, err := s.directCaller(ctx, userID)
	if err != nil {
		return err
	}
	changes, err := s.leaseChanges(ctx, tx, c, hostID, ls)
	if err != nil || len(changes) == 0 {
		return err
	}
	h, err := getHost(ctx, tx, hostID)
	if err != nil {
		return err
	}
	for _, l := range changes {
		if l.expires {
			_, err = tx.ExecContext(ctx, `UPDATE host_direct_leases SET expires_at = ? WHERE id = ?`, now, l.id)
		} else if l.why == "" {
			_, err = tx.ExecContext(ctx, `UPDATE host_direct_leases SET recording = ? WHERE id = ?`, l.policy, l.id)
		} else {
			err = s.recordEnd(ctx, tx, h, l.directLease, errors.New(l.why))
		}
		if err != nil {
			return err
		}
	}
	return bumpDirect(ctx, tx, hostID)
}

// recordEnd ends the lease before its time, which is audited with why.
func (s *Service) recordEnd(ctx context.Context, tx *sql.Tx, h Host, l directLease, why error) error {
	if _, err := tx.ExecContext(ctx, `UPDATE host_direct_leases SET ended_at = ? WHERE id = ?`, s.clock.Now().UTC(), l.id); err != nil {
		return err
	}
	return s.rec.RecordTx(ctx, tx, audit.Entry{Actor: &audit.System, Action: "host.direct.end", Target: hostTarget(h),
		Details: map[string]any{"lease": l.id, "user_id": l.user, "login": l.login, "fingerprint": l.fingerprint,
			"reason": strings.TrimPrefix(why.Error(), "hosts: ")}})
}

// checkDirectAddress says what is wrong with a host's direct address and
// port.
func checkDirectAddress(address *string, port *int) []string {
	var out []string
	if address != nil && *address != "" {
		if p := checkAddress(*address); p != "" {
			out = append(out, "direct_"+p)
		}
	}
	if port != nil && (*port < 1 || *port > 65535) {
		out = append(out, "direct_port: must be 1-65535")
	}
	return out
}
