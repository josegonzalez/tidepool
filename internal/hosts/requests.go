package hosts

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// States of an access request.
const (
	RequestPending   = "pending"
	RequestApproved  = "approved"
	RequestDenied    = "denied"
	RequestCancelled = "cancelled"
	RequestExpired   = "expired"
)

// Decisions on one.
const (
	DecisionApprove = "approve"
	DecisionDeny    = "deny"
)

// Limits of access requests.
const (
	// MaxPendingRequests is how many a user may have pending.
	MaxPendingRequests = 10
	// MaxRequestHosts is how many hosts one may be for.
	MaxRequestHosts = 200
	// MaxReason is the longest reason, in characters.
	MaxReason = 500
	// RequestLasts is how long one waits for its approvals.
	RequestLasts = 24 * time.Hour
	// MinGrant is the shortest time to ask for.
	MinGrant = time.Minute
	// MaxRequestsAnHour is how many a user may make in an hour, whatever
	// became of them.
	MaxRequestsAnHour = 30
	// MaxRequests is how many requests a list has at most, and
	// maxCandidates how many are read to find them.
	MaxRequests   = 200
	maxCandidates = 1000
)

var (
	// ErrCantRequest means the user may not ask for that login there, or
	// can't see the host.
	ErrCantRequest = errors.New("hosts: the login can't be requested")
	// ErrTooManyRequests means the user has MaxPendingRequests pending.
	ErrTooManyRequests = errors.New("hosts: too many pending access requests")
	// ErrSameRequest means the user has the same request pending.
	ErrSameRequest = errors.New("hosts: the same access request is pending")
	// ErrRequestOver means the request was decided, cancelled or expired.
	ErrRequestOver = errors.New("hosts: the access request is no longer pending")
	// ErrOwnRequest means a user tried to decide on their own request.
	ErrOwnRequest = errors.New("hosts: nobody decides on their own access request")
	// ErrRequestLapsed means the login can't be had on any of the
	// request's hosts any more.
	ErrRequestLapsed = errors.New("hosts: the login can't be had any more")
	// ErrRequestChanged means the approver may approve for none of the
	// hosts they were shown any more.
	ErrRequestChanged = errors.New("hosts: none of the hosts can be approved any more")
)

// TooOftenError means the user did What, such as "asked for access", Most
// times in the last hour, and may again after Wait.
type TooOftenError struct {
	What string
	Most int
	Wait time.Duration
}

func (e *TooOftenError) Error() string {
	return fmt.Sprintf("hosts: the user %s %d times in the last hour", e.What, e.Most)
}

// NewRequest is an access request to make: for the login on the host
// with the id or name Host, or on every host matching Labels. HostIDs,
// unless nil, are the hosts its user was shown: it is for no other.
type NewRequest struct {
	Host     string
	Labels   map[string]string
	HostIDs  []string
	Login    string
	Sudo     bool
	Duration time.Duration
	Reason   string
}

// Request is a user's request for a grant, as its reader may see it.
type Request struct {
	ID       string
	UserID   string
	Username string
	Login    string
	Sudo     bool
	// Selector are the labels the hosts were chosen by, nil for one host.
	Selector  permissions.Labels
	Reason    string
	Duration  time.Duration
	State     string
	CreatedAt time.Time
	ExpiresAt time.Time
	DecidedAt time.Time
	GrantID   string
	// Hosts are those it is for that the reader may know of, and Hidden
	// how many more there are.
	Hosts     []RequestHost
	Hidden    int
	Decisions []Decision
	// CanDecide is set when the reader may approve or deny it now.
	CanDecide bool
}

// RequestHost is a host a request is for.
type RequestHost struct {
	Host Host
	// Lapsed is why the login can't be had there any more, "" when it
	// can: such a host isn't covered when the request is approved.
	Lapsed string
	// Needs is how many approvers its profile requires, and Has how many
	// approved who may still.
	Needs, Has int
	// CanDecide is set when the reader may approve or deny the request
	// for this host now.
	CanDecide bool
}

// Decision is what an approver said.
type Decision struct {
	UserID   string
	Username string
	Decision string
	Reason   string
	At       time.Time
	// Counts is set for an approval that counts for some host now.
	Counts bool
	// on are the ids of the hosts an approval was for. The value is set
	// when they acted as an admin, not by their permission sets alone, as
	// with a token that isn't an admin's.
	on map[string]bool
}

// reads are the users and hosts of several requests, each read once.
type reads struct {
	users map[string]Caller
	hosts map[string]hostRead
}

type hostRead struct {
	Host
	profile Profile
	made    map[string]string
}

func newReads() reads { return reads{users: map[string]Caller{}, hosts: map[string]hostRead{}} }

// people reads the users that aren't among them. One who is gone or
// disabled may do nothing.
func (s *Service) people(ctx context.Context, rd reads, ids ...string) error {
	for _, id := range ids {
		if _, ok := rd.users[id]; ok {
			continue
		}
		c, ok, err := s.creator(ctx, id)
		if err != nil {
			return fmt.Errorf("hosts: reading user %s: %w", id, err)
		}
		if !ok {
			c = Caller{}
		}
		rd.users[id] = c
	}
	return nil
}

func (s *Service) readHost(ctx context.Context, q querier, rd reads, id string) (hostRead, error) {
	if h, ok := rd.hosts[id]; ok {
		return h, nil
	}
	h, p, err := s.hostAndProfile(ctx, q, id)
	if err != nil {
		return hostRead{}, err
	}
	made, err := madeLogins(ctx, q, id)
	if err != nil {
		return hostRead{}, err
	}
	rd.hosts[id] = hostRead{h, p, made}
	return rd.hosts[id], nil
}

// whole is the caller with their own account and permission sets, which
// the caller of an admin's request comes without, and as an admin only
// when they act as one.
func (s *Service) whole(ctx context.Context, c Caller) (Caller, error) {
	rd := newReads()
	if err := s.people(ctx, rd, c.UserID); err != nil {
		return Caller{}, err
	}
	full := rd.users[c.UserID]
	full.Admin = full.Admin && c.Admin
	return full, nil
}

// lapsed is why the user can't have the login on the host any more, "" when
// they can, by a grant from the source.
func lapsed(c Caller, h hostRead, r Request, source string) string {
	p := h.profile
	switch {
	case h.State != StateActive:
		return "the host is deregistered"
	case len(p.Problems) > 0:
		return "the host's profile has problems"
	case r.Selector != nil && !r.Selector.Matches(h.LabelMap()):
		return "the host no longer matches the labels"
	case c.UserID == "":
		return "the user is gone or disabled"
	}
	may, sudo := c.mayHave(source, h.Host, p.Settings, r.Login)
	if !may || r.Sudo && !sudo {
		return "the user may not ask for it"
	}
	if r.Sudo && !p.Settings.Sudo {
		return "the host's profile allows no sudo"
	}
	now := time.Unix(0, 0)
	a := accessOf(c, h.Host, p, h.made, []Grant{{ID: "x", Login: r.Login, Sudo: r.Sudo, Source: source, StartsAt: now, ExpiresAt: now.Add(time.Hour)}}, now)
	login := r.Login
	if login == permissions.Self {
		login = c.Login
	}
	// Their own account is the one the host's agent makes for them, not one
	// somebody mapped that has their name.
	if !a.Allows(login) || r.Login == permissions.Self && !a.IsOwn(login) {
		return "the host's profile doesn't allow it, or the account there is someone else's"
	}
	return ""
}

// validReason reports whether others can read a reason as it is: on one
// line, and without the characters that change the order it is shown in.
func validReason(s string) bool {
	return utf8.RuneCountInString(s) <= MaxReason && readable(s)
}

func readable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || r >= '\u202a' && r <= '\u202e' || r >= '\u2066' && r <= '\u2069'
	})
}

func (n *NewRequest) check() error {
	n.Reason = strings.TrimSpace(n.Reason)
	switch {
	case (n.Host == "") == (len(n.Labels) == 0):
		return invalid("host: give a host or labels, not both")
	case n.Login != permissions.Self && !permissions.ValidLogin(n.Login):
		return invalid("login: must be a login name such as deploy, or @self for your own account")
	case n.Sudo && n.Login != permissions.Self:
		return invalid("sudo: is for your own account only")
	case n.Reason == "" || !validReason(n.Reason):
		return invalid(fmt.Sprintf("reason: must be 1 to %d characters on one line", MaxReason))
	case len(n.HostIDs) > MaxRequestHosts:
		return invalid(fmt.Sprintf("host_ids: at most %d", MaxRequestHosts))
	case n.Duration < MinGrant || n.Duration%time.Second != 0:
		return invalid("duration: must be at least 1m, in whole seconds")
	}
	if err := permissions.CheckLabels("labels", n.Labels); err != nil {
		return invalid(strings.Replace(err.Error(), "labels", "labels:", 1))
	}
	return nil
}

// RequestAccess makes an access request for the caller, which waits for
// its approvers.
func (s *Service) RequestAccess(ctx context.Context, by Caller, n NewRequest) (Request, error) {
	if err := n.check(); err != nil {
		return Request{}, err
	}
	c, err := s.whole(ctx, by)
	if err != nil {
		return Request{}, err
	}
	now := s.clock.Now().UTC()
	r := Request{ID: newID(), UserID: c.UserID, Login: n.Login, Sudo: n.Sudo, Reason: n.Reason, Duration: n.Duration, State: RequestPending,
		CreatedAt: now, ExpiresAt: now.Add(RequestLasts)}
	var selector any
	if n.Host == "" {
		r.Selector = maps.Clone(n.Labels)
		b, err := json.Marshal(r.Selector)
		if err != nil {
			return Request{}, err
		}
		selector = string(b)
	}
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		hs, err := s.requestable(ctx, tx, c, n, r, SourceJIT)
		if err != nil {
			return err
		}
		ids := make([]string, len(hs))
		for i, h := range hs {
			ids[i] = h.ID
		}
		if err := s.roomForRequest(ctx, tx, r, ids); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO access_requests (id, user_id, login, sudo, label_selector, reason, duration_seconds, state, created_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, r.ID, r.UserID, r.Login, r.Sudo, selector, r.Reason, int64(r.Duration/time.Second), r.State, r.CreatedAt, r.ExpiresAt); err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, `INSERT INTO access_request_hosts (request_id, host_id) VALUES (?, ?)`, r.ID, id); err != nil {
				return err
			}
		}
		return s.recordRequest(ctx, tx, r, ids, "access.request", c, "asks for "+describe(r), nil)
	})
	if err != nil {
		return Request{}, err
	}
	s.requestChanged(r.ID)
	return s.AccessRequest(ctx, by, r.ID)
}

// CheckRequest returns the hosts that RequestAccess would ask for with n
// now, with the approvals each needs, or the error it would return for
// them, and changes nothing. It doesn't look at the reason, nor at how many
// requests the caller has.
func (s *Service) CheckRequest(ctx context.Context, by Caller, n NewRequest) ([]RequestHost, error) {
	n.Reason = "-"
	if err := n.check(); err != nil {
		return nil, err
	}
	c, err := s.whole(ctx, by)
	if err != nil {
		return nil, err
	}
	r := Request{UserID: c.UserID, Login: n.Login, Sudo: n.Sudo, Duration: n.Duration}
	if n.Host == "" {
		r.Selector = maps.Clone(n.Labels)
	}
	var out []RequestHost
	err = s.st.ReadTx(ctx, func(tx *sql.Tx) error {
		hs, err := s.requestable(ctx, tx, c, n, r, SourceJIT)
		if err != nil {
			return err
		}
		for _, h := range hs {
			p, err := s.hostProfile(ctx, tx, h)
			if err != nil {
				return err
			}
			out = append(out, RequestHost{Host: h, Needs: max(p.Settings.ApprovalsRequired, 1)})
		}
		return nil
	})
	return out, err
}

// requestable are the hosts of a new request, or of a grant from the
// source: the one it names, or those that match its labels and where the
// caller may have the login. A host the caller can't see answers as one
// there isn't.
func (s *Service) requestable(ctx context.Context, tx *sql.Tx, c Caller, n NewRequest, r Request, source string) ([]Host, error) {
	q := hostQuery + ` WHERE h.deregistered_at IS NULL AND (? = '' OR h.id = ? OR lower(h.name) = lower(?)) ORDER BY h.name`
	rows, err := tx.QueryContext(ctx, q, n.Host, n.Host, n.Host)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var all []Host
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		all = append(all, h)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	if err := labels(ctx, tx, all); err != nil {
		return nil, err
	}
	if n.Host != "" && len(all) > 1 {
		// A name shaped like another host's id: the id wins.
		all = slices.DeleteFunc(all, func(h Host) bool { return h.ID != n.Host })
	}
	var out []Host
	for _, h := range all {
		if n.HostIDs != nil && !slices.Contains(n.HostIDs, h.ID) || !c.sees(h) || r.Selector != nil && !r.Selector.Matches(h.LabelMap()) {
			continue
		}
		p, err := s.hostProfile(ctx, tx, h)
		if err != nil {
			return nil, err
		}
		made, err := madeLogins(ctx, tx, h.ID)
		if err != nil {
			return nil, err
		}
		if lapsed(c, hostRead{h, p, made}, r, source) != "" {
			continue
		}
		if most := p.Settings.JITMaxDuration.Std(); r.Duration > most {
			return nil, invalid(fmt.Sprintf("duration: the profile of host %s allows at most %s", h.Name, most))
		}
		out = append(out, h)
	}
	switch {
	case len(out) == 0 && source == SourceBreakglass:
		return nil, ErrCantBreakGlass
	case len(out) == 0:
		return nil, ErrCantRequest
	case len(out) > MaxRequestHosts:
		return nil, invalid(fmt.Sprintf("labels: match %d hosts, and at most %d can be asked for at once", len(out), MaxRequestHosts))
	}
	return out, nil
}

// roomForRequest refuses a request beyond those its user may make in an
// hour or have pending, or the same as one of them.
func (s *Service) roomForRequest(ctx context.Context, tx *sql.Tx, r Request, ids []string) error {
	var nth time.Time
	err := tx.QueryRowContext(ctx, `SELECT created_at FROM access_requests WHERE user_id = ? AND created_at > ? ORDER BY created_at DESC LIMIT 1 OFFSET ?`,
		r.UserID, r.CreatedAt.Add(-time.Hour), MaxRequestsAnHour-1).Scan(&nth)
	switch {
	case err == nil:
		return tooOften("asked for access", MaxRequestsAnHour, nth, r.CreatedAt)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	pending, err := readRequests(ctx, tx, `WHERE r.user_id = ? AND r.state = ? AND r.expires_at > ?`, r.UserID, RequestPending, r.CreatedAt)
	if err != nil {
		return err
	}
	if len(pending) >= MaxPendingRequests {
		return ErrTooManyRequests
	}
	want := slices.Sorted(slices.Values(ids))
	for _, o := range pending {
		has, err := requestHosts(ctx, tx, o.ID)
		if err != nil {
			return err
		}
		if o.Login == r.Login && o.Sudo == r.Sudo && slices.Equal(has, want) {
			return ErrSameRequest
		}
	}
	return nil
}

// tooOften is the refusal at now of what the user did most times since
// first.
func tooOften(what string, most int, first, now time.Time) error {
	return &TooOftenError{What: what, Most: most, Wait: min(max(first.Add(time.Hour).Sub(now), time.Second), time.Hour)}
}

func readRequests(ctx context.Context, q querier, where string, args ...any) ([]Request, error) {
	rows, err := q.QueryContext(ctx, `SELECT r.id, r.user_id, COALESCE(u.username, ''), r.login, r.sudo, r.label_selector, r.reason, r.duration_seconds, r.state,
		r.created_at, r.expires_at, r.decided_at, COALESCE(r.grant_id, '') FROM access_requests r LEFT JOIN users u ON u.id = r.user_id `+where, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Request
	for rows.Next() {
		var r Request
		var selector sql.NullString
		var decided sql.NullTime
		var secs int64
		if err := rows.Scan(&r.ID, &r.UserID, &r.Username, &r.Login, &r.Sudo, &selector, &r.Reason, &secs, &r.State, &r.CreatedAt, &r.ExpiresAt,
			&decided, &r.GrantID); err != nil {
			return nil, err
		}
		r.Duration, r.DecidedAt = time.Duration(secs)*time.Second, decided.Time
		if selector.Valid {
			if err := json.Unmarshal([]byte(selector.String), &r.Selector); err != nil || len(r.Selector) == 0 {
				return nil, fmt.Errorf("hosts: the labels of request %s can't be read: %q", r.ID, selector.String)
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func requestHosts(ctx context.Context, q querier, id string) ([]string, error) {
	return stringsOf(ctx, q, `SELECT host_id FROM access_request_hosts WHERE request_id = ? ORDER BY host_id`, id)
}

func stringsOf(ctx context.Context, q querier, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func readDecisions(ctx context.Context, q querier, id string) ([]Decision, error) {
	rows, err := q.QueryContext(ctx, `SELECT a.approver_id, COALESCE(u.username, ''), a.decision, a.reason, a.at FROM access_approvals a
		LEFT JOIN users u ON u.id = a.approver_id WHERE a.request_id = ? ORDER BY a.at, a.approver_id`, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Decision
	for rows.Next() {
		var d Decision
		if err := rows.Scan(&d.UserID, &d.Username, &d.Decision, &d.Reason, &d.At); err != nil {
			return nil, err
		}
		d.on = map[string]bool{}
		out = append(out, d)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	on, err := q.QueryContext(ctx, `SELECT approver_id, host_id, as_admin FROM access_approval_hosts WHERE request_id = ?`, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = on.Close() }()
	for on.Next() {
		var by, host string
		var asAdmin bool
		if err := on.Scan(&by, &host, &asAdmin); err != nil {
			return nil, err
		}
		for _, d := range out {
			if d.UserID == by {
				d.on[host] = asAdmin
			}
		}
	}
	return out, on.Err()
}

// weigh fills in the request's hosts as they are now, and which of its
// approvals count on each: those that were for the host, of people who may
// still approve there.
func (s *Service) weigh(ctx context.Context, q querier, r *Request, rd reads) error {
	ids, err := requestHosts(ctx, q, r.ID)
	if err != nil {
		return err
	}
	r.Hosts = nil
	for _, id := range ids {
		h, err := s.readHost(ctx, q, rd, id)
		if err != nil {
			return err
		}
		rh := RequestHost{Host: h.Host, Lapsed: lapsed(rd.users[r.UserID], h, *r, SourceJIT), Needs: max(h.profile.Settings.ApprovalsRequired, 1)}
		for i, d := range r.Decisions {
			by := rd.users[d.UserID]
			asAdmin, was := d.on[id]
			by.Admin = by.Admin && asAdmin
			if was && d.Decision == DecisionApprove && d.UserID != r.UserID && mayApprove(by, h.Host, h.profile) {
				rh.Has++
				r.Decisions[i].Counts = true
			}
		}
		r.Hosts = append(r.Hosts, rh)
	}
	return nil
}

// decidable are the request's hosts for which the caller may approve,
// none for its requester.
func decidable(c Caller, r Request, rd reads) map[string]bool {
	out := map[string]bool{}
	for _, rh := range r.Hosts {
		if h := rd.hosts[rh.Host.ID]; c.UserID != r.UserID && mayApprove(c, h.Host, h.profile) {
			out[rh.Host.ID] = true
		}
	}
	return out
}

// view is the request as the caller may see it, false for one they may
// not: its requester sees it, an admin, whoever may decide on it now, and
// whoever did. rd has its people already: they are read from the same
// connections as q, of which there are few, so reading them here could wait
// for one while holding another, as could every other reader.
func (s *Service) view(ctx context.Context, q querier, c Caller, r Request, rd reads) (Request, bool, error) {
	if err := s.weigh(ctx, q, &r, rd); err != nil {
		return Request{}, false, err
	}
	may := decidable(c, r, rd)
	if r.State == RequestPending && !s.clock.Now().Before(r.ExpiresAt) {
		r.State, r.DecidedAt = RequestExpired, r.ExpiresAt
	}
	r.CanDecide = r.State == RequestPending && len(may) > 0
	for i, h := range r.Hosts {
		r.Hosts[i].CanDecide = r.CanDecide && may[h.Host.ID]
	}
	if c.Admin {
		return r, true, nil
	}
	// Its requester reads of hosts only what they may see otherwise.
	shows := func(h Host) bool { return may[h.ID] }
	if c.UserID == r.UserID {
		shows = c.sees
	} else if !r.CanDecide && !slices.ContainsFunc(r.Decisions, func(d Decision) bool { return d.UserID == c.UserID }) {
		return Request{}, false, nil
	}
	all := len(r.Hosts)
	r.Hosts = slices.DeleteFunc(r.Hosts, func(h RequestHost) bool { return !shows(h.Host) })
	r.Hidden = all - len(r.Hosts)
	return r, true, nil
}

// AccessRequest returns the request with the id as the caller may see it,
// or ErrNotFound.
func (s *Service) AccessRequest(ctx context.Context, c Caller, id string) (Request, error) {
	list, err := s.requests(ctx, c, 1, `WHERE r.id = ?`, id)
	if err == nil && len(list) == 0 {
		err = ErrNotFound
	}
	if err != nil {
		return Request{}, err
	}
	return list[0], nil
}

// Requests lists the requests the caller may see, the pending ones first
// and then the newest, at most 200, among the first 1,000 that may be
// theirs to see.
func (s *Service) Requests(ctx context.Context, c Caller) ([]Request, error) {
	now := s.clock.Now().UTC()
	return s.requests(ctx, c, MaxRequests, `WHERE ? OR r.user_id = ? OR r.state = 'pending' AND r.expires_at > ? OR EXISTS (SELECT 1 FROM access_approvals a WHERE a.request_id = r.id AND a.approver_id = ?)
		ORDER BY r.state = 'pending' AND r.expires_at > ? DESC, r.created_at DESC, r.id LIMIT ?`, c.Admin, c.UserID, now, c.UserID, now, maxCandidates)
}

// OwnRequests lists the caller's own requests, the pending ones first and
// then the newest, at most MaxRequests, whatever others asked for since.
func (s *Service) OwnRequests(ctx context.Context, c Caller) ([]Request, error) {
	return s.requests(ctx, c, MaxRequests, `WHERE r.user_id = ? ORDER BY r.state = 'pending' AND r.expires_at > ? DESC, r.created_at DESC, r.id LIMIT ?`,
		c.UserID, s.clock.Now().UTC(), MaxRequests)
}

// Decidable are the requests somebody may decide on: List has at most
// MaxRequests of the Total, and Waiting is how many of all they didn't
// approve yet.
type Decidable struct {
	List           []Request
	Total, Waiting int
}

// ToDecide returns the pending requests the caller may decide on, those they
// didn't approve yet first and then the newest, among the first 1,000 that
// may be theirs to decide.
func (s *Service) ToDecide(ctx context.Context, c Caller) (Decidable, error) {
	var out Decidable
	list, err := s.requests(ctx, c, maxCandidates, `WHERE r.state = 'pending' AND r.expires_at > ? AND r.user_id != ?
		ORDER BY EXISTS (SELECT 1 FROM access_approvals a WHERE a.request_id = r.id AND a.approver_id = ?), r.created_at DESC, r.id LIMIT ?`,
		s.clock.Now().UTC(), c.UserID, c.UserID, maxCandidates)
	for _, r := range list {
		if !r.CanDecide {
			continue
		}
		if out.Total++; !r.ApprovedBy(c.UserID) {
			out.Waiting++
		}
		if len(out.List) < MaxRequests {
			out.List = append(out.List, r)
		}
	}
	return out, err
}

// ApprovedBy reports whether the user approved the request and it counts.
func (r Request) ApprovedBy(userID string) bool {
	return slices.ContainsFunc(r.Decisions, func(d Decision) bool {
		return d.UserID == userID && d.Decision == DecisionApprove && d.Counts
	})
}

// requests lists at most most of the requests, those the caller may see.
func (s *Service) requests(ctx context.Context, c Caller, most int, where string, args ...any) ([]Request, error) {
	out := []Request{}
	c, err := s.whole(ctx, c)
	if err != nil {
		return nil, err
	}
	if c.UserID == "" {
		// Gone or disabled.
		return out, nil
	}
	var all []Request
	err = s.st.ReadTx(ctx, func(tx *sql.Tx) (err error) {
		if all, err = readRequests(ctx, tx, where, args...); err != nil {
			return err
		}
		for i := range all {
			if all[i].Decisions, err = readDecisions(ctx, tx, all[i].ID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	rd := newReads()
	for _, r := range all {
		if err := s.people(ctx, rd, involved(r)...); err != nil {
			return nil, err
		}
	}
	err = s.st.ReadTx(ctx, func(tx *sql.Tx) error {
		for _, r := range all {
			v, ok, err := s.view(ctx, tx, c, r, rd)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			if out = append(out, v); len(out) == most {
				break
			}
		}
		return nil
	})
	return out, err
}

// involved are the ids of the request's user and of those who decided.
func involved(r Request) []string {
	ids := []string{r.UserID}
	for _, d := range r.Decisions {
		ids = append(ids, d.UserID)
	}
	return ids
}

// errMeanwhile is that someone decided while a decision was worked out.
var errMeanwhile = errors.New("hosts: the request changed meanwhile")

// maxDecides is how often Decide starts over when others decide at the
// same time.
const maxDecides = 5

// Decide approves or denies the pending request as the caller. A denial
// ends it. An approval grants it once every host it can still be had on
// has the distinct approvers its profile requires, counting only those who
// may still approve; the grant covers those hosts, from now on. An approval
// is for the hosts the caller may approve for, of those with the ids shown
// unless it is nil, and adds to those they approved before: one that they
// come to decide on later isn't approved unseen.
func (s *Service) Decide(ctx context.Context, c Caller, id, decision, reason string, shown []string) (Request, error) {
	reason = strings.TrimSpace(reason)
	if !validReason(reason) {
		return Request{}, invalid(fmt.Sprintf("reason: must be at most %d characters on one line", MaxReason))
	}
	if decision == DecisionDeny && reason == "" {
		return Request{}, invalid("reason: say why, for the one who asked")
	}
	c, err := s.whole(ctx, c)
	if err != nil {
		return Request{}, err
	}
	var changed []string
	err = errMeanwhile
	for n := 0; n < maxDecides && errors.Is(err, errMeanwhile); n++ {
		// People are read outside the transaction that writes.
		var seen Request
		if seen, err = s.AccessRequest(ctx, c, id); err != nil {
			return Request{}, err
		}
		rd := newReads()
		// The caller as they act now.
		rd.users[c.UserID] = c
		if err = s.people(ctx, rd, involved(seen)...); err != nil {
			return Request{}, err
		}
		err = s.st.Tx(ctx, func(tx *sql.Tx) (err error) {
			changed, err = s.decideTx(ctx, tx, c, id, decision, reason, shown, rd)
			return err
		})
	}
	if err != nil {
		return Request{}, err
	}
	for _, h := range changed {
		s.accessChanged(h)
	}
	s.requestChanged(id)
	return s.AccessRequest(ctx, c, id)
}

// pendingTx reads the request, which must be pending.
func (s *Service) pendingTx(ctx context.Context, tx *sql.Tx, id string) (Request, error) {
	list, err := readRequests(ctx, tx, `WHERE r.id = ?`, id)
	switch {
	case err != nil:
		return Request{}, err
	case len(list) == 0:
		return Request{}, ErrNotFound
	case list[0].State != RequestPending || !s.clock.Now().Before(list[0].ExpiresAt):
		return Request{}, ErrRequestOver
	}
	return list[0], nil
}

func (s *Service) decideTx(ctx context.Context, tx *sql.Tx, c Caller, id, decision, reason string, shown []string, rd reads) ([]string, error) {
	r, err := s.pendingTx(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if c.UserID == r.UserID {
		return nil, ErrOwnRequest
	}
	if err := s.weigh(ctx, tx, &r, rd); err != nil {
		return nil, err
	}
	may := decidable(c, r, rd)
	if len(may) == 0 {
		// They decided before, and may no longer.
		return nil, ErrForbidden
	}
	now := s.clock.Now().UTC()
	if _, err := tx.ExecContext(ctx, `INSERT INTO access_approvals (request_id, approver_id, decision, reason, at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (request_id, approver_id) DO UPDATE SET decision = excluded.decision, reason = excluded.reason, at = excluded.at`,
		id, c.UserID, decision, reason, now); err != nil {
		return nil, err
	}
	details := map[string]any{}
	if decision == DecisionApprove {
		for h := range may {
			if shown != nil && !slices.Contains(shown, h) {
				delete(may, h)
			}
		}
		if len(may) == 0 {
			return nil, ErrRequestChanged
		}
		approved := slices.Sorted(maps.Keys(may))
		for _, h := range approved {
			if _, err := tx.ExecContext(ctx, `INSERT INTO access_approval_hosts (request_id, approver_id, host_id, as_admin) VALUES (?, ?, ?, ?)
				ON CONFLICT DO UPDATE SET as_admin = max(as_admin, excluded.as_admin)`, id, c.UserID, h, c.Admin); err != nil {
				return nil, err
			}
		}
		details["approved_hosts"] = approved
	}
	if r.Decisions, err = readDecisions(ctx, tx, id); err != nil {
		return nil, err
	}
	for _, d := range r.Decisions {
		if _, ok := rd.users[d.UserID]; !ok {
			return nil, errMeanwhile
		}
	}
	if err := s.weigh(ctx, tx, &r, rd); err != nil {
		return nil, err
	}
	ids := make([]string, len(r.Hosts))
	for i, h := range r.Hosts {
		ids[i] = h.Host.ID
	}
	if reason != "" {
		details["decision_reason"] = reason
	}
	if decision == DecisionDeny {
		if err := s.closeRequest(ctx, tx, id, RequestDenied, ""); err != nil {
			return nil, err
		}
		return nil, s.recordRequest(ctx, tx, r, ids, "access.deny", c, "denied "+describe(r), details)
	}
	var on []string
	enough := true
	for _, h := range r.Hosts {
		if h.Lapsed == "" {
			on = append(on, h.Host.ID)
			enough = enough && h.Has >= h.Needs
		}
	}
	if len(on) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrRequestLapsed, r.Hosts[0].Lapsed)
	}
	if err := s.recordRequest(ctx, tx, r, ids, "access.approve", c, "approved "+describe(r), details); err != nil || !enough {
		return nil, err
	}
	g, err := s.addGrantTx(ctx, tx, Grant{UserID: r.UserID, Login: r.Login, Sudo: r.Sudo, Selector: r.Selector, Source: SourceJIT, RequestID: r.ID,
		ExpiresAt: now.Add(r.Duration)}, on)
	if err != nil {
		return nil, err
	}
	return on, s.closeRequest(ctx, tx, id, RequestApproved, g.ID)
}

func (s *Service) closeRequest(ctx context.Context, tx *sql.Tx, id, state, grantID string) error {
	_, err := tx.ExecContext(ctx, `UPDATE access_requests SET state = ?, decided_at = ?, grant_id = NULLIF(?, '') WHERE id = ?`,
		state, s.clock.Now().UTC(), grantID, id)
	return err
}

// CancelRequest withdraws the caller's own pending request.
func (s *Service) CancelRequest(ctx context.Context, c Caller, id string) (Request, error) {
	seen, err := s.AccessRequest(ctx, c, id)
	if err != nil {
		return Request{}, err
	}
	if seen.UserID != c.UserID {
		return Request{}, ErrForbidden
	}
	if err := s.endRequest(ctx, id, RequestCancelled, "access.cancel", c, "cancelled "); err != nil {
		return Request{}, err
	}
	return s.AccessRequest(ctx, c, id)
}

func (s *Service) endRequest(ctx context.Context, id, state, action string, c Caller, did string) error {
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		var r Request
		var err error
		if state == RequestExpired {
			var list []Request
			if list, err = readRequests(ctx, tx, `WHERE r.id = ? AND r.state = ?`, id, RequestPending); err == nil && len(list) == 1 {
				r = list[0]
			}
		} else {
			r, err = s.pendingTx(ctx, tx, id)
		}
		if err != nil || r.ID == "" {
			return err
		}
		ids, err := requestHosts(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := s.closeRequest(ctx, tx, id, state, ""); err != nil {
			return err
		}
		return s.recordRequest(ctx, tx, r, ids, action, c, did+describe(r), nil)
	})
	if err == nil {
		s.requestChanged(id)
	}
	return err
}

// expireRequests closes the pending requests nobody decided on in time.
func (s *Service) expireRequests(ctx context.Context) error {
	ids, err := stringsOf(ctx, s.st.ReadDB(), `SELECT id FROM access_requests WHERE state = ? AND expires_at <= ? ORDER BY id`, RequestPending, s.clock.Now().UTC())
	for _, id := range ids {
		err = errors.Join(err, s.endRequest(ctx, id, RequestExpired, "access.request_expire", Caller{}, "nobody decided in time on "))
	}
	return err
}

func describe(r Request) string {
	what := r.Login
	if what == permissions.Self {
		what = "their own account"
	}
	if r.Sudo {
		what += " with sudo"
	}
	return fmt.Sprintf("%s for %s", what, r.Duration)
}

// recordRequest records what happened to a request, audited and in the
// feed of its requester and the admins. A caller without an id is the
// server itself.
func (s *Service) recordRequest(ctx context.Context, tx *sql.Tx, r Request, ids []string, action string, by Caller, summary string, details map[string]any) error {
	after := map[string]any{"request_id": r.ID, "user_id": r.UserID, "login": r.Login, "sudo": r.Sudo, "hosts": ids, "duration": r.Duration.String(), "reason": r.Reason}
	if r.Selector != nil {
		after["labels"] = r.Selector
	}
	var actor *audit.Actor
	if by.UserID == "" {
		actor = &audit.System
	}
	if err := s.rec.RecordTx(ctx, tx, audit.Entry{Actor: actor, Action: action, Target: audit.Target{Type: "access_request", ID: r.ID}, After: after, Details: details}); err != nil || s.feed == nil {
		return err
	}
	name := ""
	if by.UserID != "" {
		if err := tx.QueryRowContext(ctx, `SELECT username FROM users WHERE id = ?`, by.UserID).Scan(&name); err != nil {
			return err
		}
	}
	a, err := s.feed.RecordTx(ctx, tx, activity.Entry{Kind: activity.KindLifecycle, Action: action, ActorID: by.UserID, ActorName: name, OwnerID: r.UserID,
		TargetType: "access_request", TargetID: r.ID, TargetName: "access request", Summary: summary})
	if err == nil {
		s.st.AfterCommit(tx, func() { s.feed.Publish(a) })
	}
	return err
}

// OnRequest registers fn to be called with the id of each access request
// that was made or whose state or approvals changed, for the notices to
// approvers and requesters (§7.22). Call it before serving.
func (s *Service) OnRequest(fn func(id string)) { s.onRequest = append(s.onRequest, fn) }

func (s *Service) requestChanged(id string) {
	for _, fn := range s.onRequest {
		fn(id)
	}
}
