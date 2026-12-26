package hosts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// Modes of a host.
const (
	ModeAgent     = "agent"
	ModeAgentless = "agentless"
)

// States of a host.
const (
	StateActive       = "active"
	StateDeregistered = "deregistered"
)

// Sources of a label (§7.35.8).
const (
	LabelEnrollment = "enrollment"
	LabelUI         = "ui"
	LabelAgent      = "agent"
	LabelDiscovery  = "discovery"
)

// ReservedLabels are the keys a host's agent reports, which the UI and
// API can't set.
var ReservedLabels = []string{"arch", "hostname", "os"}

// MaxLabels is the most labels people give a host or a join token; the
// labels its agent or discovery reports don't count.
const MaxLabels = 64

var (
	// ErrForbidden means the caller may not do that to the host or token.
	ErrForbidden = errors.New("hosts: not allowed")
	// ErrDeregistered means the host is deregistered.
	ErrDeregistered = errors.New("hosts: the host is deregistered")
	// ErrEnforced means the gateway is the only way in to the host, or is
	// about to be, so deregistering it would leave nobody a way in.
	ErrEnforced = errors.New("hosts: the gateway is the only way in to the host")
	// ErrForceConnected means a user who isn't an admin asked to force the
	// deregistration of such a host while its agent is connected and could
	// still open it.
	ErrForceConnected = errors.New("hosts: only an admin forces this while the host's agent is connected")
	// ErrConfirmAdmin means a user who isn't an admin asked for a join
	// token that confirms in advance that the host may be closed.
	ErrConfirmAdmin = errors.New("hosts: only an admin confirms that a host may be closed")
	// ErrNoAgent means the host is agentless, so nothing is enforced on it.
	ErrNoAgent = errors.New("hosts: the host has no agent")
	// ErrMode means the change applies only to an agentless host.
	ErrMode = errors.New("hosts: only an agentless host has an address")
	// ErrNamesApplied means that the certificates for a host name it alone
	// already, by the lines its agent set. Were its admin to say so too, the
	// host would refuse every login once the agent takes these out.
	ErrNamesApplied = errors.New("hosts: certificates for the host name it alone already")
)

// Label is one of a host's labels.
type Label struct {
	Key, Value string
	// Source is LabelEnrollment, LabelUI, LabelAgent or LabelDiscovery.
	Source string
}

// Reported reports whether the label comes from the host's agent or
// discovery rather than from people, who then can't change it.
func (l Label) Reported() bool { return l.Source == LabelAgent || l.Source == LabelDiscovery }

// The values of Host.Trust.
const (
	TrustOK     = "ok"
	TrustFailed = "failed"
)

// Host is a registered host.
type Host struct {
	ID        string
	Name      string
	ProfileID string
	// ProfileName is empty for a deregistered host whose profile was
	// deleted since.
	ProfileName string
	// Mode is ModeAgent or ModeAgentless.
	Mode string
	// Address and Port are where an agentless host's sshd listens.
	Address string
	Port    int
	// DirectAddress and DirectPort are where users reach a host with an
	// agent themselves, past the gateway (§7.35.4), as an admin set them,
	// "" for not at all. DirectReady says that its sshd lets in the direct
	// logins, as its agent said on the tunnel that is open, and DirectError
	// what keeps the agent from that, for admins only.
	DirectAddress string
	DirectPort    int
	DirectReady   bool
	DirectError   string
	// State is StateActive or StateDeregistered.
	State           string
	AgentLastSeenAt time.Time
	AgentVersion    string
	// EnrolledBy is the user who enrolled or registered the host, and
	// EnrolledByName their username.
	EnrolledBy     string
	EnrolledByName string
	// NamedByAdmin is set for a host an admin registered or first
	// enrolled, whose name comes before that of a server someone shares
	// (§7.11.2).
	NamedByAdmin   bool
	EnrolledAt     time.Time
	UpdatedAt      time.Time
	DeregisteredAt time.Time
	// Trust is whether the host's sshd follows the SSH CA's keys
	// (§7.35.1), as its agent last said: TrustOK, TrustFailed, or ""
	// before its first report. TrustError is what keeps sshd from them,
	// and TrustMatchCA the file of CA keys that a Match block of its sshd
	// names instead of Tidepool's, "" for none. SSHDWarning is what may keep
	// the gateway out of a host whose sshd follows them. All three are for
	// admins only. TrustChangedAt is when any of them last changed.
	Trust          string
	TrustError     string
	TrustMatchCA   string
	SSHDWarning    string
	TrustChangedAt time.Time
	// GatewayOnly says that the gateway is the only way in (§7.35.4), and
	// EnforceError what is wrong with that, as its agent last said;
	// Enforcements has what it means. EnforceClosed says that the agent's
	// settings for that are in place, also while something undoes them.
	// EnforceChangedAt is when any of them last changed, and
	// EnforceReportedAt when the agent last said them.
	GatewayOnly       bool
	EnforceClosed     bool
	EnforceError      string
	EnforceChangedAt  time.Time
	EnforceReportedAt time.Time
	// ConfirmedAt is when an admin confirmed that the gateway may become
	// the only way in to the host, zero until one did, and ConfirmedBy
	// that admin's username, empty when they are gone.
	ConfirmedAt time.Time
	ConfirmedBy string
	// CertNames is what an admin says certificates for the host name:
	// CertNamesHost or CertNamesLogin. For an agent-enrolled host
	// NamesApplied says that its sshd takes the host's own name, as its
	// agent said on the tunnel that is open, and NamesError what keeps the
	// agent from having it do so, for admins only.
	CertNames    string
	NamesApplied bool
	NamesError   string
	// KeyState is the state of its SSH host keys (§7.11.7):
	// hostkeys.StatePinned; StatePending when none is pinned and one waits
	// for an admin; StateChanged when one waits that doesn't match those
	// pinned; or "" when Tidepool knows none.
	KeyState string
	// Health is whether the host can be reached (§7.35.10): HealthUnknown,
	// HealthOK, HealthUnreachable, HealthKeyChanged or HealthKeyPending.
	// HealthError is what keeps it from being reached, for admins only,
	// and HealthChangedAt when Health last changed, zero when that isn't
	// recorded yet. recordedHealth is Health as it was recorded last.
	Health          string
	HealthError     string
	HealthChangedAt time.Time
	recordedHealth  string
	// Cleanup is what its agent undid once it was deregistered.
	Cleanup Cleanup
	// Labels are ordered by key.
	Labels []Label
}

// LabelMap is the host's labels by key.
func (h Host) LabelMap() map[string]string {
	m := make(map[string]string, len(h.Labels))
	for _, l := range h.Labels {
		m[l.Key] = l.Value
	}
	return m
}

// Caller is who asks: a user, whether an admin, and their effective
// permissions, with host profile ids.
type Caller struct {
	UserID string
	Admin  bool
	Perms  permissions.Permissions
	// Login, UID and GID are the user's own account (§7.9.2), as an
	// agent makes it on a host; only Options.Creator sets them.
	Login    string
	UID, GID int
}

// sees reports whether the caller can see the host (§7.26.4).
func (c Caller) sees(h Host) bool {
	return c.Admin || (h.State == StateActive && c.Perms.SeesHost(h.ProfileID, h.LabelMap()))
}

// covers reports whether the host is within the caller's enroll scope.
func (c Caller) covers(h Host) bool {
	return c.Admin || c.Perms.EnrollCovers(h.ProfileID, h.LabelMap())
}

// Tokens makes and revokes join tokens: *enroll.Service.
type Tokens interface {
	CreateTokenTx(ctx context.Context, tx *sql.Tx, n enroll.NewToken) (string, enroll.Token, error)
	UsableHostTokens(ctx context.Context) ([]enroll.Token, error)
	GetToken(ctx context.Context, id string) (enroll.Token, error)
	RevokeToken(ctx context.Context, id string) error
	RevokeHostTx(ctx context.Context, tx *sql.Tx, id string) (tokens, certs int, notify func(), err error)
}

// Ref is a profile's id and name.
type Ref struct{ ID, Name string }

// ProfileRefs lists every profile's id and name, for the profile names
// permission sets give.
func (s *Service) ProfileRefs(ctx context.Context) ([]Ref, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT id, name FROM host_profiles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Ref
	for rows.Next() {
		var r Ref
		if err := rows.Scan(&r.ID, &r.Name); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

const hostQuery = `SELECT h.id, h.name, h.profile_id, coalesce(p.name, ''), h.mode, coalesce(h.address, ''), h.port, h.state,
	h.agent_last_seen_at, coalesce(h.agent_version, ''), h.enrolled_by, coalesce(u.username, ''), h.enrolled_at,
	h.updated_at, h.deregistered_at, h.trust_error, coalesce(h.trust_match_ca, ''), h.sshd_warning, h.trust_changed_at,
	coalesce(h.gateway_only, 0), coalesce(h.enforce_error, ''), h.enforce_changed_at, coalesce(h.enforce_closed, 0),
	h.enforce_reported_at, h.enforce_confirmed_at, coalesce((SELECT username FROM users WHERE id = h.enforce_confirmed_by), ''),
	h.named_by_admin, h.cert_names, h.names_applied, h.names_error, h.health, h.health_error, h.health_changed_at,
	h.cleanup, h.remove_homes, h.cleanup_removed, h.cleanup_left, h.cleanup_at,
	h.direct_address, h.direct_port, h.direct_ready, h.direct_error
	FROM hosts h LEFT JOIN host_profiles p ON p.id = h.profile_id LEFT JOIN users u ON u.id = h.enrolled_by`

func scanHost(sc scanner) (Host, error) {
	var h Host
	var seen, gone, changed, enforced, said, confirmed, health, cleaned sql.NullTime
	var trust sql.NullString
	var removed, left string
	err := sc.Scan(&h.ID, &h.Name, &h.ProfileID, &h.ProfileName, &h.Mode, &h.Address, &h.Port, &h.State, &seen,
		&h.AgentVersion, &h.EnrolledBy, &h.EnrolledByName, &h.EnrolledAt, &h.UpdatedAt, &gone, &trust, &h.TrustMatchCA, &h.SSHDWarning, &changed,
		&h.GatewayOnly, &h.EnforceError, &enforced, &h.EnforceClosed, &said, &confirmed, &h.ConfirmedBy, &h.NamedByAdmin,
		&h.CertNames, &h.NamesApplied, &h.NamesError, &h.Health, &h.HealthError, &health,
		&h.Cleanup.State, &h.Cleanup.RemoveHomes, &removed, &left, &cleaned,
		&h.DirectAddress, &h.DirectPort, &h.DirectReady, &h.DirectError)
	if errors.Is(err, sql.ErrNoRows) {
		return Host{}, ErrNotFound
	}
	if err == nil {
		err = h.Cleanup.scan(removed, left, cleaned)
	}
	h.AgentLastSeenAt, h.DeregisteredAt, h.TrustChangedAt = seen.Time, gone.Time, changed.Time
	h.EnforceChangedAt, h.EnforceReportedAt, h.ConfirmedAt = enforced.Time, said.Time, confirmed.Time
	h.HealthChangedAt = health.Time
	if trust.Valid {
		h.Trust, h.TrustError = TrustOK, trust.String
		if h.TrustError != "" {
			h.Trust = TrustFailed
		}
	}
	return h, err
}

// labels fills in the hosts' labels.
func labels(ctx context.Context, q querier, hs []Host) error {
	if len(hs) == 0 {
		return nil
	}
	at := make(map[string]int, len(hs))
	args := make([]any, len(hs))
	for i, h := range hs {
		at[h.ID], args[i] = i, h.ID
	}
	rows, err := q.QueryContext(ctx, `SELECT host_id, key, value, source FROM host_labels WHERE host_id IN (?`+
		strings.Repeat(", ?", len(hs)-1)+`) ORDER BY host_id, key`, args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		var l Label
		if err := rows.Scan(&id, &l.Key, &l.Value, &l.Source); err != nil {
			return err
		}
		hs[at[id]].Labels = append(hs[at[id]].Labels, l)
	}
	return rows.Err()
}

func getHost(ctx context.Context, q querier, id string) (Host, error) {
	h, err := scanHost(q.QueryRowContext(ctx, hostQuery+` WHERE h.id = ?`, id))
	if err != nil {
		return Host{}, err
	}
	hs := []Host{h}
	err = errors.Join(labels(ctx, q, hs), keyStates(ctx, q, hs))
	return hs[0], err
}

// Hosts lists the live hosts the caller can see, ordered by name.
func (s *Service) Hosts(ctx context.Context, c Caller) ([]Host, error) {
	all, err := s.liveHosts(ctx)
	if err != nil {
		return nil, err
	}
	out := []Host{}
	for _, h := range all {
		if c.sees(h) {
			out = append(out, h)
		}
	}
	return out, nil
}

// liveHosts lists every live host, ordered by name.
func (s *Service) liveHosts(ctx context.Context) ([]Host, error) {
	q := s.st.ReadDB()
	rows, err := q.QueryContext(ctx, hostQuery+` WHERE h.deregistered_at IS NULL ORDER BY h.name`)
	if err != nil {
		return nil, err
	}
	var all []Host
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		all = append(all, h)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	if err := errors.Join(labels(ctx, q, all), keyStates(ctx, q, all)); err != nil {
		return nil, err
	}
	return all, nil
}

// Host returns the host with the id, if the caller can see it: only
// admins see deregistered hosts.
func (s *Service) Host(ctx context.Context, c Caller, id string) (Host, error) {
	h, err := getHost(ctx, s.st.ReadDB(), id)
	if err != nil {
		return Host{}, err
	}
	if !c.sees(h) {
		return Host{}, ErrNotFound
	}
	return h, nil
}

var hostnameRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

const (
	badAddress  = "address: must be an IP address or a host name"
	hereAddress = "address: must not be an unspecified, loopback, link-local, multicast, broadcast or cloud metadata address"
)

// numericRE is a last label that makes a name an IPv4 address to
// inet_aton: a decimal, octal or hexadecimal number.
var numericRE = regexp.MustCompile(`^([0-9]+|0x[0-9a-f]*)$`)

// checkAddress returns what is wrong with a host's address, or "". It
// refuses the addresses the gateway never connects to (RefusedAddr), and the numeric spellings of IPv4 addresses some resolvers
// take, such as 127.1, 0x7f000001 and 2130706433. A name can still
// resolve to such an address, which is checked again when it is dialed
// (Dialer).
func checkAddress(s string) string {
	if ip, err := netip.ParseAddr(s); err == nil {
		switch {
		case ip.Zone() != "":
			return badAddress
		case RefusedAddr(ip):
			return hereAddress
		}
		return ""
	}
	if len(s) > 253 || !hostnameRE.MatchString(s) {
		return badAddress
	}
	last := strings.ToLower(s[strings.LastIndexByte(s, '.')+1:])
	if numericRE.MatchString(last) {
		return "address: must be written as four numbers from 0 to 255 without leading zeros if it is an IPv4 address"
	}
	if last == "localhost" {
		return hereAddress
	}
	return ""
}

const badName = "name: must be 1-64 letters, digits, ., _ and -, starting with a letter or digit, and not shaped like an id (26 of a-z and 2-7)"

// checkLabels checks labels the UI, API or a join token sets, under
// field.
func checkLabels(field string, l map[string]string) []string {
	var out []string
	if len(l) > MaxLabels {
		out = append(out, fmt.Sprintf("%s: must have at most %d labels", field, MaxLabels))
	}
	for _, k := range slices.Sorted(maps.Keys(l)) {
		v := l[k]
		switch {
		case !permissions.ValidLabelKey(k):
			out = append(out, fmt.Sprintf("%s: key %q must be 1-63 lowercase letters, digits and . _ / -, starting with a letter or digit", field, k))
		case slices.Contains(ReservedLabels, k):
			out = append(out, fmt.Sprintf("%s.%s: is reported by the host's agent", field, k))
		case v == permissions.Any || permissions.CheckLabels(field, map[string]string{k: v}) != nil:
			out = append(out, fmt.Sprintf("%s.%s: must be up to 63 letters, digits and . _ -", field, k))
		}
	}
	return out
}

func hostTarget(h Host) audit.Target { return audit.Target{Type: "host", ID: h.ID, Name: h.Name} }

func hostView(h Host) map[string]any {
	v := map[string]any{"name": h.Name, "profile_id": h.ProfileID, "mode": h.Mode, "labels": h.LabelMap(), "certificate_names": h.CertNames}
	if h.Mode == ModeAgentless {
		v["address"], v["port"] = h.Address, h.Port
	}
	if h.DirectAddress != "" {
		v["direct_address"], v["direct_port"] = h.DirectAddress, h.DirectPort
	}
	return v
}

// NewHost is an agentless host to register.
type NewHost struct {
	Name    string
	Address string
	// Port is the host's SSH port; 0 means 22.
	Port int
	// Profile is the profile's id or name.
	Profile string
	Labels  map[string]string
	// HostKey is the host's SSH public key or a known_hosts line for it;
	// empty leaves the key to be accepted on first connection.
	HostKey string
	// HostKeySharing confirms the other machines that have the key
	// (hostkeys.SharedError).
	HostKeySharing string
	// CertNames is what certificates for it name, CertNamesHost when "".
	CertNames string
}

// Registered is a host just registered, with its pinned key's
// fingerprint if one was pasted.
type Registered struct {
	Host
	Fingerprint string
}

// Register adds an agentless host (§7.35.1), audited as host.register.
// Only admins register hosts.
func (s *Service) Register(ctx context.Context, c Caller, n NewHost) (Registered, error) {
	if !c.Admin {
		return Registered{}, ErrForbidden
	}
	if n.Port == 0 {
		n.Port = 22
	}
	var problems []string
	if !ValidHostName(n.Name) {
		problems = append(problems, badName)
	}
	if p := checkAddress(n.Address); p != "" {
		problems = append(problems, p)
	}
	if n.Port < 1 || n.Port > 65535 {
		problems = append(problems, "port: must be 1-65535")
	}
	if n.CertNames == "" {
		n.CertNames = CertNamesHost
	}
	problems = append(problems, checkCertNames(n.CertNames)...)
	problems = append(problems, checkLabels("labels", n.Labels)...)
	var pub ssh.PublicKey
	if n.HostKey != "" {
		var err error
		if pub, err = hostkeys.ParseHostKey(n.HostKey, n.Address, n.Port); err != nil {
			problems = append(problems, "host_key: "+strings.TrimPrefix(err.Error(), "hostkeys: "))
		}
	}
	if len(problems) > 0 {
		return Registered{}, invalid(problems...)
	}
	var out Registered
	var also []hostkeys.Known
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		p, err := findProfile(ctx, s.cfg(), tx, n.Profile)
		if errors.Is(err, ErrNotFound) {
			return invalid("profile: names no host profile")
		}
		if err != nil {
			return err
		}
		now := s.clock.Now().UTC()
		h := Host{ID: newID(), Name: n.Name, ProfileID: p.ID, ProfileName: p.Name, Mode: ModeAgentless, Health: HealthUnknown, Address: n.Address,
			Port: n.Port, DirectPort: 22, State: StateActive, EnrolledBy: c.UserID, NamedByAdmin: true, EnrolledAt: now, UpdatedAt: now,
			CertNames: n.CertNames}
		_, err = tx.ExecContext(ctx, `INSERT INTO hosts (id, name, profile_id, mode, address, port, state, enrolled_by,
			enrolled_at, updated_at, cert_names, named_by_admin, enrolled_by_admin) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1)`,
			h.ID, h.Name, h.ProfileID, h.Mode, h.Address, h.Port, h.State, h.EnrolledBy, now, now, h.CertNames)
		if isUnique(err) {
			return ErrNameTaken
		}
		if err != nil {
			return err
		}
		if h.Labels, err = putLabels(ctx, tx, h.ID, nil, n.Labels, LabelEnrollment); err != nil {
			return err
		}
		details := map[string]any{}
		if pub != nil {
			if out.Fingerprint, also, err = s.keys.PinTx(ctx, tx, h.ID, pub, c.UserID, false, n.HostKeySharing); err != nil {
				return err
			}
			h.KeyState = hostkeys.StatePinned
			details["host_key"] = out.Fingerprint
			hostkeys.SharedDetails(details, also)
		}
		out.Host = h
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "host.register", Target: hostTarget(h), After: hostView(h), Details: details})
	})
	if err != nil {
		return Registered{}, err
	}
	// The agents of other hosts with the key may have to let certificates
	// for this one in (AgentCertPrefix).
	for _, k := range also {
		if k.Kind == pki.KindHost && !k.Deregistered {
			for _, fn := range s.onTrust {
				fn(k.ID)
			}
		}
	}
	return out, nil
}

// putLabels writes labels with the source, keeping the source of those
// that don't change, and deletes the keys in remove. It returns the
// host's labels.
func putLabels(ctx context.Context, tx *sql.Tx, id string, remove []string, set map[string]string, source string) ([]Label, error) {
	for _, k := range remove {
		if _, err := tx.ExecContext(ctx, `DELETE FROM host_labels WHERE host_id = ? AND key = ?`, id, k); err != nil {
			return nil, err
		}
	}
	for _, k := range slices.Sorted(maps.Keys(set)) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO host_labels (host_id, key, value, source) VALUES (?, ?, ?, ?)
			ON CONFLICT (host_id, key) DO UPDATE SET value = excluded.value, source = excluded.source
			WHERE value != excluded.value`, id, k, set[k], source); err != nil {
			return nil, err
		}
	}
	hs := []Host{{ID: id}}
	err := labels(ctx, tx, hs)
	return hs[0].Labels, err
}

// LabelChange sets and removes labels.
type LabelChange struct {
	Set    map[string]string
	Remove []string
}

// SetLabels changes a live host's labels (§7.35.8), audited as
// host.labels: admins on any host, enrollers within their scope. Labels
// the agent or discovery set can't be changed.
func (s *Service) SetLabels(ctx context.Context, c Caller, id string, ch LabelChange) (Host, error) {
	problems := checkLabels("set", ch.Set)
	for _, k := range ch.Remove {
		if _, both := ch.Set[k]; both {
			problems = append(problems, fmt.Sprintf("remove: %q is also set", k))
		}
	}
	if len(problems) > 0 {
		return Host{}, invalid(problems...)
	}
	var h Host
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if h, err = s.liveHost(ctx, tx, c, id); err != nil {
			return err
		}
		before := h.LabelMap()
		after := maps.Clone(before)
		for _, l := range h.Labels {
			_, set := ch.Set[l.Key]
			if (set || slices.Contains(ch.Remove, l.Key)) && l.Reported() {
				return invalid(fmt.Sprintf("labels.%s: is set by the host's %s and can't be changed", l.Key, l.Source))
			}
		}
		maps.Copy(after, ch.Set)
		for _, k := range ch.Remove {
			delete(after, k)
		}
		// Only the labels people set count, and a host that has too many
		// can still lose or change them.
		had, has := 0, len(after)
		for _, l := range h.Labels {
			if l.Reported() {
				has--
			} else {
				had++
			}
		}
		if has > MaxLabels && has > had {
			return invalid(fmt.Sprintf("labels: must have at most %d labels", MaxLabels))
		}
		if maps.Equal(before, after) {
			return errUnchanged
		}
		if !c.Admin && !c.Perms.EnrollEdits(h.ProfileID, before, after) {
			return ErrForbidden
		}
		if h.Labels, err = putLabels(ctx, tx, h.ID, ch.Remove, ch.Set, LabelUI); err != nil {
			return err
		}
		if err := s.touch(ctx, tx, &h); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "host.labels", Target: hostTarget(h),
			Before: map[string]any{"labels": before}, After: map[string]any{"labels": after}})
	})
	if errors.Is(err, errUnchanged) {
		audit.Skip(ctx)
		return h, nil
	}
	if err == nil {
		s.accessChanged(h.ID)
	}
	return h, err
}

// liveHost returns a live host the caller can see, inside tx.
func (s *Service) liveHost(ctx context.Context, tx *sql.Tx, c Caller, id string) (Host, error) {
	h, err := getHost(ctx, tx, id)
	switch {
	case err != nil:
		return Host{}, err
	case !c.sees(h):
		return Host{}, ErrNotFound
	case h.State != StateActive:
		return Host{}, ErrDeregistered
	}
	return h, nil
}

func (s *Service) touch(ctx context.Context, tx *sql.Tx, h *Host) error {
	h.UpdatedAt = s.clock.Now().UTC()
	_, err := tx.ExecContext(ctx, `UPDATE hosts SET updated_at = ? WHERE id = ?`, h.UpdatedAt, h.ID)
	return err
}

// HostChange is an admin's change to a host; nil fields stay.
type HostChange struct {
	// Profile is the profile's id or name.
	Profile *string
	// Address and Port apply to an agentless host only.
	Address *string
	Port    *int
	// DirectAddress and DirectPort apply to a host with an agent only; ""
	// takes the address away.
	DirectAddress *string
	DirectPort    *int
	// CertNames is what certificates for the host name (Host.CertNames).
	CertNames *string
}

// checkCertNames says what is wrong with a value of Host.CertNames.
func checkCertNames(v string) []string {
	if v == CertNamesHost || v == CertNamesLogin {
		return nil
	}
	return []string{"certificate_names: must be host or login"}
}

// Update changes a live host's profile, what certificates for it name, and an
// agentless host's address and port or the direct ones of another, audited as host.update. Only admins change hosts.
func (s *Service) Update(ctx context.Context, c Caller, id string, ch HostChange) (Host, error) {
	if !c.Admin {
		return Host{}, ErrForbidden
	}
	var problems []string
	if ch.Address != nil {
		if p := checkAddress(*ch.Address); p != "" {
			problems = append(problems, p)
		}
	}
	if ch.Port != nil && (*ch.Port < 1 || *ch.Port > 65535) {
		problems = append(problems, "port: must be 1-65535")
	}
	if ch.CertNames != nil {
		problems = append(problems, checkCertNames(*ch.CertNames)...)
	}
	problems = append(problems, checkDirectAddress(ch.DirectAddress, ch.DirectPort)...)
	if len(problems) > 0 {
		return Host{}, invalid(problems...)
	}
	var h Host
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if h, err = s.liveHost(ctx, tx, c, id); err != nil {
			return err
		}
		if (ch.Address != nil || ch.Port != nil) && h.Mode != ModeAgentless {
			return ErrMode
		}
		if (ch.DirectAddress != nil || ch.DirectPort != nil) && h.Mode != ModeAgent {
			return ErrNoAgent
		}
		before := hostView(h)
		if ch.Profile != nil {
			p, err := findProfile(ctx, s.cfg(), tx, *ch.Profile)
			if errors.Is(err, ErrNotFound) {
				return invalid("profile: names no host profile")
			}
			if err != nil {
				return err
			}
			h.ProfileID, h.ProfileName = p.ID, p.Name
		}
		if ch.Address != nil {
			h.Address = *ch.Address
		}
		if ch.Port != nil {
			h.Port = *ch.Port
		}
		if ch.DirectPort != nil {
			h.DirectPort = *ch.DirectPort
		}
		if ch.DirectAddress != nil {
			h.DirectAddress = *ch.DirectAddress
		}
		if h.DirectAddress == "" {
			if ch.DirectPort != nil {
				return invalid("direct_port: needs a direct_address")
			}
			h.DirectPort = 22
		}
		if ch.CertNames != nil {
			if *ch.CertNames == CertNamesHost && h.CertNames != CertNamesHost && h.Mode == ModeAgent && h.NamesApplied {
				return ErrNamesApplied
			}
			h.CertNames = *ch.CertNames
		}
		after := hostView(h)
		if fmt.Sprint(before) == fmt.Sprint(after) {
			return errUnchanged
		}
		h.UpdatedAt = s.clock.Now().UTC()
		if _, err := tx.ExecContext(ctx, `UPDATE hosts SET profile_id = ?, address = nullif(?, ''), port = ?, cert_names = ?, direct_address = ?,
			direct_port = ?, updated_at = ? WHERE id = ?`, h.ProfileID, h.Address, h.Port, h.CertNames, h.DirectAddress, h.DirectPort, h.UpdatedAt, h.ID); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "host.update", Target: hostTarget(h), Before: before, After: after})
	})
	if errors.Is(err, errUnchanged) {
		audit.Skip(ctx)
		return h, nil
	}
	if err == nil {
		s.accessChanged(h.ID)
	}
	return h, err
}

// Deregistered is a host just deregistered, with how many join tokens
// and agent certificates were revoked.
type Deregistered struct {
	Host
	Tokens, Certs int
	// Shared are the hosts without an agent that its machine is also
	// registered as, nil for none: nobody can log in there either once its
	// agent has cleaned up.
	Shared *SharedError
}

// DeregisterOptions are what Deregister was told besides the host.
type DeregisterOptions struct {
	// Force deregisters a host that the gateway is the only way in to, and
	// one whose machine is also registered without an agent.
	Force bool
	// Closed only the former, for whoever was told that it is closed, and
	// OtherHosts only the latter, for whoever was told of those hosts.
	Closed     bool
	OtherHosts bool
	// OtherHostsSeen is the SharedError.Code of those hosts, for whoever was
	// told of them earlier: others meanwhile are refused again. CodeKey is
	// the key it was made with; without one it confirms nothing.
	OtherHostsSeen string
	CodeKey        []byte
	// RemoveHomes has the agent remove the homes of the accounts it made.
	RemoveHomes bool
}

// Deregister deregisters a live host (§7.35.11): admins any host,
// enrollers one within their scope. Its usable join tokens and its
// agent's certificates are revoked, which ends its connections, grants on
// it end, its name is free for another host, and it is audited as
// host.deregister. Its agent then undoes what it set up there and says so
// (CleanedUp), once it is told. A host that the gateway is the only way in
// to, or is about to be, is ErrEnforced without Force or Closed, which take an
// admin while its agent is connected (ErrForceConnected).
func (s *Service) Deregister(ctx context.Context, c Caller, id string, o DeregisterOptions) (Deregistered, error) {
	var out Deregistered
	var notify func()
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		h, err := s.liveHost(ctx, tx, c, id)
		if err != nil {
			return err
		}
		if !c.covers(h) {
			return ErrForbidden
		}
		closed, err := s.closedTx(ctx, tx, h)
		if err != nil {
			return err
		}
		if closed && !o.Force && !o.Closed {
			if !c.Admin && !stale(h, s.clock.Now()) {
				// Asking the caller to confirm it would be for nothing.
				return fmt.Errorf("%w: %w", ErrEnforced, ErrForceConnected)
			}
			return ErrEnforced
		}
		if closed && !c.Admin && !stale(h, s.clock.Now()) {
			return ErrForceConnected
		}
		if o.RemoveHomes {
			switch {
			case h.Mode != ModeAgent:
				return invalid("remove_homes: the host has no agent, so Tidepool made no accounts on it")
			case !c.Admin:
				return ErrRemoveHomes
			}
		}
		if h.Mode == ModeAgent {
			if out.Shared, err = s.sharedTx(ctx, tx, c, h); err != nil {
				return err
			}
			if out.Shared != nil && !o.Force && !o.OtherHosts && !out.Shared.seen(o) {
				return out.Shared
			}
			h.Cleanup = Cleanup{State: CleanupPending, RemoveHomes: o.RemoveHomes}
		}
		now := s.clock.Now().UTC()
		h.State, h.DeregisteredAt, h.UpdatedAt = StateDeregistered, now, now
		if _, err := tx.ExecContext(ctx, `UPDATE hosts SET state = ?, deregistered_at = ?, updated_at = ?, cleanup = ?, remove_homes = ? WHERE id = ?`,
			h.State, now, now, h.Cleanup.State, h.Cleanup.RemoveHomes, h.ID); err != nil {
			return err
		}
		out.Host = h
		if out.Tokens, out.Certs, notify, err = s.tokens.RevokeHostTx(ctx, tx, h.ID); err != nil {
			return err
		}
		details := map[string]any{"join_tokens": out.Tokens, "agent_certs": out.Certs}
		if o.RemoveHomes {
			details["remove_homes"] = true
		}
		if out.Shared != nil {
			details["other_hosts"] = out.Shared.all
		}
		if closed {
			// What the agent said last, for whoever has to get in again.
			said := map[string]any{"gateway_only": h.GatewayOnly, "closed": h.EnforceClosed, "error": h.EnforceError}
			if !h.EnforceReportedAt.IsZero() {
				said["reported_at"] = h.EnforceReportedAt.UTC().Format(time.RFC3339)
			}
			details["forced"], details["enforcement"] = true, said
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "host.deregister", Target: hostTarget(h), Before: hostView(h),
			Details: details})
	})
	if err != nil {
		return Deregistered{}, err
	}
	notify()
	s.accessChanged(out.ID)
	return out, nil
}

// NewJoinToken is a host join token to create.
type NewJoinToken struct {
	// Profile is the profile's id or name.
	Profile string
	Labels  map[string]string
	// HostID names an enrolled host the token enrolls again, as when
	// its agent's identity was lost. The host keeps its profile and
	// labels, so Profile is then empty or the host's, and Labels empty.
	HostID string
	// Name, which only an admin gives, names the host instead of its
	// agent.
	Name string
	// Confirm, which only an admin sets, confirms in advance that the
	// gateway may become the only way in to the host (ConfirmEnforcement).
	Confirm bool
}

// JoinToken is a host join token just made, with its value, which is
// shown only now.
type JoinToken struct {
	enroll.Token
	Value       string
	ProfileName string
}

// CreateJoinToken makes a host join token (§7.35.1). Admins make any;
// an enroller one whose profile and labels an enroll_hosts entry allows,
// and for HostID, one for a host within their scope. The host or profile
// is read in the transaction that adds the token, so one deregistered or
// deleted meanwhile leaves no token.
func (s *Service) CreateJoinToken(ctx context.Context, c Caller, n NewJoinToken) (JoinToken, error) {
	if problems := checkLabels("labels", n.Labels); len(problems) > 0 {
		return JoinToken{}, invalid(problems...)
	}
	if n.Confirm && !c.Admin {
		return JoinToken{}, ErrConfirmAdmin
	}
	var out JoinToken
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		var t enroll.NewToken
		var err error
		if n.HostID != "" {
			t, out.ProfileName, err = againToken(ctx, tx, c, n)
		} else {
			t, out.ProfileName, err = s.newHostToken(ctx, tx, c, n)
		}
		if err != nil {
			return err
		}
		t.Kind, t.ConfirmEnforcement = pki.KindHost, n.Confirm
		out.Value, out.Token, err = s.tokens.CreateTokenTx(ctx, tx, t)
		return err
	})
	if err != nil {
		return JoinToken{}, err
	}
	return out, nil
}

// againToken is the token that enrolls the host n.HostID again, and the
// host's profile's name.
func againToken(ctx context.Context, tx *sql.Tx, c Caller, n NewJoinToken) (enroll.NewToken, string, error) {
	if len(n.Labels) > 0 {
		return enroll.NewToken{}, "", invalid("labels: a host enrolled again keeps its labels")
	}
	if n.Name != "" {
		return enroll.NewToken{}, "", invalid("name: a host enrolled again keeps its name")
	}
	h, err := getHost(ctx, tx, n.HostID)
	switch {
	case errors.Is(err, ErrNotFound) || (err == nil && !c.sees(h)):
		err = invalid("host_id: names no host")
	case err != nil:
	case h.State != StateActive:
		err = ErrDeregistered
	case h.Mode != ModeAgent:
		err = invalid("host_id: names an agentless host")
	case !c.covers(h):
		err = ErrForbidden
	case n.Profile != "" && n.Profile != h.ProfileID && !strings.EqualFold(n.Profile, h.ProfileName):
		err = invalid("profile: isn't the host's, which a host enrolled again keeps")
	}
	return enroll.NewToken{ProfileID: h.ProfileID, TargetID: h.ID}, h.ProfileName, err
}

// newHostToken is the token that enrolls a new host, and its profile's
// name. A non-admin gets one answer for a profile that doesn't exist and
// one they may not use, so names can't be guessed.
func (s *Service) newHostToken(ctx context.Context, tx *sql.Tx, c Caller, n NewJoinToken) (enroll.NewToken, string, error) {
	if n.Profile == "" {
		return enroll.NewToken{}, "", invalid("profile: is required")
	}
	p, err := findProfile(ctx, s.cfg(), tx, n.Profile)
	missing := errors.Is(err, ErrNotFound)
	switch {
	case err != nil && !missing:
		return enroll.NewToken{}, "", err
	case !c.Admin && (missing || n.Name != "" || !c.Perms.CanEnroll(p.ID, n.Labels)):
		return enroll.NewToken{}, "", ErrForbidden
	case missing:
		return enroll.NewToken{}, "", invalid("profile: names no host profile")
	}
	if n.Name != "" {
		if !ValidHostName(n.Name) {
			return enroll.NewToken{}, "", invalid(badName)
		}
		// Checked again when the host enrolls.
		var taken int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM hosts WHERE lower(name) = lower(?) AND deregistered_at IS NULL`,
			n.Name).Scan(&taken); err != nil {
			return enroll.NewToken{}, "", err
		}
		if taken > 0 {
			return enroll.NewToken{}, "", ErrNameTaken
		}
	}
	return enroll.NewToken{ProfileID: p.ID, Labels: n.Labels, HostName: n.Name}, p.Name, nil
}

// UsableToken is a host join token that can still be used, with the
// names of its profile and its creator, empty if they are gone.
type UsableToken struct {
	enroll.Token
	ProfileName   string
	CreatedByName string
}

// JoinTokens lists the host join tokens that can still be used, newest
// first, for admins.
func (s *Service) JoinTokens(ctx context.Context, c Caller) ([]UsableToken, error) {
	if !c.Admin {
		return nil, ErrForbidden
	}
	ts, err := s.tokens.UsableHostTokens(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]UsableToken, len(ts))
	for i, t := range ts {
		out[i].Token = t
		if err := s.st.ReadDB().QueryRowContext(ctx, `SELECT coalesce((SELECT name FROM host_profiles WHERE id = ?), ''),
			coalesce((SELECT username FROM users WHERE id = ?), '')`, t.ProfileID, t.CreatedBy).
			Scan(&out[i].ProfileName, &out[i].CreatedByName); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// RevokeJoinToken revokes a usable host join token: admins any, others
// one they made.
func (s *Service) RevokeJoinToken(ctx context.Context, c Caller, id string) error {
	t, err := s.tokens.GetToken(ctx, id)
	if errors.Is(err, enroll.ErrNotFound) || (err == nil && t.Kind != pki.KindHost) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !c.Admin && t.CreatedBy != c.UserID {
		return ErrNotFound
	}
	return s.tokens.RevokeToken(ctx, id)
}

// EnrollableProfiles lists the profiles the caller may make join tokens
// for, ordered by name: every profile for an admin.
func (s *Service) EnrollableProfiles(ctx context.Context, c Caller) ([]Profile, error) {
	all, err := s.Profiles(ctx)
	if err != nil {
		return nil, err
	}
	out := []Profile{}
	for _, p := range all {
		if c.Admin || slices.ContainsFunc(c.Perms.EnrollHosts, func(e permissions.EnrollHosts) bool {
			return slices.Contains(e.Profiles, permissions.Any) || slices.Contains(e.Profiles, p.ID)
		}) {
			out = append(out, p)
		}
	}
	return out, nil
}
