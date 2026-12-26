// Package previews is HTTP port previews (PRD §7.18): URLs on the
// preview domain (users.preview.domain) that forward to a port on a
// server through its agent's tunnel.
//
// A preview's URL is <subdomain>.<domain>, where the subdomain is the
// default <port>-<vm>-<user> or one the owner chose. The subdomain is
// stored with the preview and found by an exact match, so a host name is
// never taken apart into a port, a server and a user. Each preview is
// private (signed-in users who can reach the server) or public (anyone
// with the link), as its owner chose or its template forces (§7.18.2).
//
// Service keeps the previews; Handler (proxy.go) serves the preview
// domain's requests, apart from the UI and API: it shares neither their
// routes nor their cookies (§8.7.2).
package previews

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// A preview's access (§7.18.2).
const (
	AccessPrivate = "private"
	AccessPublic  = "public"
)

// ProtocolHTTP is the protocol of every preview: HTTP, with WebSocket
// upgrades. Raw TCP ports are forwarded through the CLI (§7.18.3).
const ProtocolHTTP = "http"

const (
	// MaxPerServer is how many previews a server can have.
	MaxPerServer = 20
	// MaxSubdomain is the longest subdomain: one DNS label.
	MaxSubdomain = 63
	// accessOwnerChoice is the template setting that leaves the access
	// to the owner.
	accessOwnerChoice = "owner_choice"
)

var (
	// ErrNotFound means there is no such preview, or the caller can't
	// see it.
	ErrNotFound = errors.New("previews: no such preview")
	// ErrDisabled means the installation has no preview domain.
	ErrDisabled = errors.New("previews: no preview domain is configured")
	// ErrSubdomainTaken means another preview has the subdomain.
	ErrSubdomainTaken = errors.New("previews: the subdomain is taken")
	// ErrPortTaken means the server already has a preview of the port.
	ErrPortTaken = errors.New("previews: the server already has a preview of the port")
	// ErrTooMany means the server has MaxPerServer previews.
	ErrTooMany = errors.New("previews: the server has too many previews")
	// ErrState means the server is terminating or terminated.
	ErrState = errors.New("previews: the server's state doesn't allow this")
	// ErrAccessForced means the server's template forces the other
	// access.
	ErrAccessForced = errors.New("previews: the template forces the access")
)

// InvalidError is a request that breaks a rule, naming the field.
type InvalidError struct {
	Field   string
	Problem string
}

func (e *InvalidError) Error() string { return "previews: " + e.Field + ": " + e.Problem }

// Preview is one preview.
type Preview struct {
	ID       string
	VMID     string
	Port     int
	Protocol string
	// Subdomain is the label before the preview domain, and Custom
	// whether the owner chose it.
	Subdomain string
	Custom    bool
	// Access is the owner's choice, and Effective what applies: the
	// template's when it forces one.
	Access    string
	Effective string
	// URL is the preview's address, "" without a preview domain.
	URL       string
	CreatedBy string
	CreatedAt time.Time
}

// Policy is what a server's template says about its previews.
type Policy struct {
	// Forced is the access the template forces, or "" when the owner
	// chooses.
	Forced string
	// Limit is each preview's rate limit, and LimitPrivate whether the
	// template itself sets one, so private previews have it too
	// (§7.18.3).
	Limit        config.RateLimit
	LimitPrivate bool
}

// effective is the access that applies to a preview whose owner chose
// access.
func (p Policy) effective(access string) string {
	if p.Forced != "" {
		return p.Forced
	}
	return access
}

// Options configures a Service.
type Options struct {
	Store    *store.Store
	Recorder *audit.Recorder
	Feed     *activity.Feed
	// Servers reads a server, as vms.Service.Get does. Required.
	Servers func(ctx context.Context, id string) (vms.VM, error)
	// Versions reads a template version, as templates.Service.Version
	// does. Required.
	Versions func(ctx context.Context, templateID string, version int) (templates.Version, error)
	// Config returns the configuration in effect. Required.
	Config func() *config.Config
	// Dial connects to a port on a server's loopback, through its
	// agent's tunnel. It answers ErrOffline for a server whose agent
	// isn't connected, ErrRefused when nothing listens on the port, and an
	// error with a *tunnel.CrowdedError when the tunnel has no room for a
	// preview, less of which a public one may take.
	Dial func(ctx context.Context, vmID string, port int, public bool) (net.Conn, error)
	// Traffic, when set, is told of each request through a server's
	// preview, for its idle timer (§7.7.1), as vms.Service.PreviewTraffic.
	Traffic func(vmID string)
	// Sessions checks the viewers of private previews. Without it no
	// one can open a private preview.
	Sessions Sessions
	// Shared reports whether a server is shared with a user (§7.17.1),
	// who may then open its private previews as its owner does. Without
	// it only owners and admins do.
	Shared func(ctx context.Context, userID, vmID string) (bool, error)
	// Key returns the key that signs preview cookies and sign-in
	// tokens. Required for private previews.
	Key func() []byte
	// ClientIP and HTTPS tell what the proxy forwards about a request's
	// client, as server.ClientIP and server.RequestHTTPS do; the TCP
	// peer and the connection's TLS when nil.
	ClientIP func(r *http.Request) string
	HTTPS    func(r *http.Request) bool
	// Left reports whether a request's client is gone though its context
	// goes on, as server.ClientLeft does; never when nil.
	Left func(r *http.Request) bool
	// Secure decides the Secure flag of a preview's cookie, as
	// auth.session.secure_cookie does the session's; HTTPS when nil.
	Secure func(r *http.Request) bool
	Clock  clock.Clock
	Logger *slog.Logger
}

// Service keeps previews and serves them.
type Service struct {
	st       *store.Store
	rec      *audit.Recorder
	feed     *activity.Feed
	servers  func(ctx context.Context, id string) (vms.VM, error)
	versions func(ctx context.Context, templateID string, version int) (templates.Version, error)
	cfg      func() *config.Config
	shared   func(ctx context.Context, userID, vmID string) (bool, error)
	clock    clock.Clock
	log      *slog.Logger

	proxy *proxy

	mu     sync.Mutex
	routes map[string]cachedRoute
	// gen counts the changes to previews, so a route read before one
	// isn't remembered after it.
	gen uint64
	// authorized is when each user's opening of each private preview
	// was last audited.
	authorized map[string]time.Time
}

// New returns a Service.
func New(o Options) *Service {
	s := &Service{st: o.Store, rec: o.Recorder, feed: o.Feed, servers: o.Servers, versions: o.Versions, cfg: o.Config,
		shared: o.Shared, clock: o.Clock, log: o.Logger, routes: map[string]cachedRoute{}, authorized: map[string]time.Time{}}
	if s.clock == nil {
		s.clock = clock.New()
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	s.proxy = newProxy(s, o)
	return s
}

func newID() string { return strings.ToLower(rand.Text()) }

// Domain returns the preview domain in effect, lowercase, or "" when
// previews are off.
func (s *Service) Domain() string { return domainOf(s.cfg()) }

func domainOf(c *config.Config) string {
	return strings.ToLower(strings.TrimSuffix(c.Users.Preview.Domain, "."))
}

// URL returns the address of the preview with the subdomain: the
// subdomain on the preview domain, with the scheme and port of
// server.public_url, which the preview domain is served beside. It is ""
// without a preview domain.
func (s *Service) URL(subdomain string) string {
	c := s.cfg()
	domain := domainOf(c)
	if domain == "" {
		return ""
	}
	scheme, port := "http", ""
	if u, err := url.Parse(c.Server.PublicURL); err == nil && u.Host != "" {
		scheme, port = u.Scheme, u.Port()
	}
	host := subdomain + "." + domain
	if port != "" {
		host = net.JoinHostPort(host, port)
	}
	return scheme + "://" + host
}

var (
	labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	// defaultLikeRE matches what only a default subdomain may look like:
	// a port, then a hyphen.
	defaultLikeRE = regexp.MustCompile(`^[0-9]+-`)
	notLabelRE    = regexp.MustCompile(`[^a-z0-9]+`)
)

// DefaultSubdomain is the default subdomain of a preview of port on the
// server named name of the user username: <port>-<vm>-<user> (§7.18.1).
// The user's part is the username in lowercase with each run of other
// characters as one hyphen, since usernames hold characters a DNS label
// can't. It reports false when that isn't a DNS label, as when it is
// over MaxSubdomain characters.
func DefaultSubdomain(port int, name, username string) (string, bool) {
	user := strings.Trim(notLabelRE.ReplaceAllString(strings.ToLower(username), "-"), "-")
	sub := strconv.Itoa(port) + "-" + name
	if user != "" {
		sub += "-" + user
	}
	return sub, labelRE.MatchString(sub)
}

// checkCustom checks a subdomain an owner chose: one DNS label that
// doesn't read as a default subdomain, so it can't take the default URL
// of someone's server.
func checkCustom(sub string) error {
	switch {
	case !labelRE.MatchString(sub):
		return &InvalidError{Field: "subdomain", Problem: "must be 1 to 63 lowercase letters, digits and hyphens, " +
			"starting and ending with a letter or digit"}
	case defaultLikeRE.MatchString(sub):
		return &InvalidError{Field: "subdomain", Problem: "can't start with digits and a hyphen, as the default subdomains do"}
	}
	return nil
}

// subdomainFor is the subdomain of p on the server v: the owner's own,
// checked, when p is custom, and the default otherwise.
func subdomainFor(p Preview, v vms.VM) (string, error) {
	if p.Custom {
		return p.Subdomain, checkCustom(p.Subdomain)
	}
	sub, ok := DefaultSubdomain(p.Port, v.Name, v.OwnerName)
	if !ok {
		return "", &InvalidError{Field: "subdomain", Problem: "is needed: the default, " + sub + ", is not a DNS label of at most 63 characters"}
	}
	return sub, nil
}

func checkPort(port int) error {
	if port < 1 || port > 65535 {
		return &InvalidError{Field: "port", Problem: "must be a port from 1 to 65535"}
	}
	return nil
}

func checkAccess(access string) error {
	if access != AccessPrivate && access != AccessPublic {
		return &InvalidError{Field: "access", Problem: "must be private or public"}
	}
	return nil
}

// PolicyOf returns what the server's template version says about its
// previews. A server whose template is gone has the installation's
// defaults.
func (s *Service) PolicyOf(ctx context.Context, v vms.VM) (Policy, error) {
	ver, err := s.versions(ctx, v.TemplateID, v.TemplateVersion)
	set, spec := ver.Settings, ver.Spec
	switch {
	case errors.Is(err, templates.ErrNotFound):
		set, spec = s.cfg().TemplateBase(), config.EmptyTemplateSpec
	case err != nil:
		return Policy{}, fmt.Errorf("previews: reading the template of %s: %w", v.ID, err)
	}
	p := Policy{Limit: set.Previews.RateLimit}
	if a := set.Previews.Access; a != accessOwnerChoice {
		p.Forced = a
	}
	p.LimitPrivate = slices.ContainsFunc(spec.Keys(), func(k string) bool { return strings.HasPrefix(k, "previews.rate_limit.") })
	return p, nil
}

type scanner interface{ Scan(dest ...any) error }

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

const columns = `id, vm_id, port, protocol, subdomain, custom, access, created_by, created_at`

func scan(r scanner) (Preview, error) {
	var p Preview
	err := r.Scan(&p.ID, &p.VMID, &p.Port, &p.Protocol, &p.Subdomain, &p.Custom, &p.Access, &p.CreatedBy, &p.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Preview{}, ErrNotFound
	}
	return p, err
}

// fill sets what a preview's row doesn't hold.
func (s *Service) fill(p Preview, pol Policy) Preview {
	p.Effective = pol.effective(p.Access)
	p.URL = s.URL(p.Subdomain)
	return p
}

func list(ctx context.Context, q querier, vmID string) ([]Preview, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+columns+` FROM previews WHERE vm_id = ? ORDER BY port`, vmID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Preview
	for rows.Next() {
		p, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// List returns the server's previews, by port.
func (s *Service) List(ctx context.Context, v vms.VM) ([]Preview, error) {
	out, err := list(ctx, s.st.ReadDB(), v.ID)
	if err != nil || len(out) == 0 {
		return out, err
	}
	pol, err := s.PolicyOf(ctx, v)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i] = s.fill(out[i], pol)
	}
	return out, nil
}

// Get returns the preview with the id and its server.
func (s *Service) Get(ctx context.Context, id string) (Preview, vms.VM, error) {
	p, err := scan(s.st.ReadDB().QueryRowContext(ctx, `SELECT `+columns+` FROM previews WHERE id = ?`, id))
	if err != nil {
		return Preview{}, vms.VM{}, err
	}
	v, err := s.servers(ctx, p.VMID)
	if errors.Is(err, vms.ErrNotFound) {
		return Preview{}, vms.VM{}, ErrNotFound
	}
	if err != nil {
		return Preview{}, vms.VM{}, err
	}
	pol, err := s.PolicyOf(ctx, v)
	if err != nil {
		return Preview{}, vms.VM{}, err
	}
	return s.fill(p, pol), v, nil
}

// gone are the states of a server that takes no previews.
var gone = []vms.State{vms.StateTerminating, vms.StateTerminated}

// AddRequest is what adding a preview asks for.
type AddRequest struct {
	Port int
	// Subdomain is the owner's own subdomain, or "" for the default.
	Subdomain string
	// Access is private or public, or "" for the template's forced
	// access, or private when the owner chooses.
	Access string
	// By is the id of the user who adds it.
	By string
}

func isUnique(err error, column string) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed") && strings.Contains(err.Error(), column)
}

// insertErr names a failed insert or update of a preview's row.
func insertErr(err error) error {
	switch {
	case isUnique(err, "previews.subdomain"):
		return ErrSubdomainTaken
	case isUnique(err, "previews.vm_id"):
		return ErrPortTaken
	}
	return err
}

func target(p Preview, v vms.VM) audit.Target {
	return audit.Target{Type: "preview", ID: p.ID, Name: strconv.Itoa(p.Port) + " on " + v.Name}
}

// view is a preview as the audit log keeps it.
func view(p Preview) map[string]any {
	return map[string]any{"port": p.Port, "subdomain": p.Subdomain, "custom": p.Custom, "access": p.Access}
}

func (s *Service) entry(ctx context.Context, v vms.VM, action, summary string) activity.Entry {
	a := audit.ActorFrom(ctx)
	e := activity.Entry{Kind: activity.KindLifecycle, Action: action, OwnerID: v.OwnerID, TargetType: "vm",
		TargetID: v.ID, TargetName: v.Name, Summary: summary}
	if a.Kind != audit.KindSystem {
		e.ActorID, e.ActorName = a.ID, a.Name
	}
	return e
}

// chooseAccess is the access to store for a preview whose owner asked
// for asked, "" for none, under the template's policy.
func chooseAccess(pol Policy, asked string) (string, error) {
	if asked == "" {
		if pol.Forced != "" {
			return pol.Forced, nil
		}
		return AccessPrivate, nil
	}
	if err := checkAccess(asked); err != nil {
		return "", err
	}
	if pol.Forced != "" && asked != pol.Forced {
		return "", ErrAccessForced
	}
	return asked, nil
}

// dropTerminated removes terminated servers' previews, so their
// subdomains are free.
func dropTerminated(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM previews WHERE vm_id IN (SELECT id FROM vms WHERE terminated_at IS NOT NULL)`)
	return err
}

// Add adds a preview of a port on the server v. Audited as preview.add.
func (s *Service) Add(ctx context.Context, v vms.VM, req AddRequest) (Preview, error) {
	if s.Domain() == "" {
		return Preview{}, ErrDisabled
	}
	if slices.Contains(gone, v.State) {
		return Preview{}, ErrState
	}
	if err := checkPort(req.Port); err != nil {
		return Preview{}, err
	}
	pol, err := s.PolicyOf(ctx, v)
	if err != nil {
		return Preview{}, err
	}
	p := Preview{ID: newID(), VMID: v.ID, Port: req.Port, Protocol: ProtocolHTTP, Subdomain: req.Subdomain,
		Custom: req.Subdomain != "", CreatedBy: req.By, CreatedAt: s.clock.Now().UTC()}
	if p.Access, err = chooseAccess(pol, req.Access); err != nil {
		return Preview{}, err
	}
	if p.Subdomain, err = subdomainFor(p, v); err != nil {
		return Preview{}, err
	}
	err = s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		if err := dropTerminated(ctx, tx); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM previews WHERE vm_id = ?`, v.ID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxPerServer {
			return ErrTooMany
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO previews (`+columns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			p.ID, p.VMID, p.Port, p.Protocol, p.Subdomain, p.Custom, p.Access, p.CreatedBy, p.CreatedAt); err != nil {
			return insertErr(err)
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "preview.add", Target: target(p, v), After: view(p),
			Details: map[string]any{"vm_id": v.ID, "vm": v.Name}}); err != nil {
			return err
		}
		return record(s.entry(ctx, v, "preview.add", fmt.Sprintf("preview of port %d added (%s)", p.Port, pol.effective(p.Access))))
	})
	if err != nil {
		return Preview{}, err
	}
	s.changed(p.ID, p.Subdomain)
	return s.fill(p, pol), nil
}

// Change is what Update changes; a nil field stays as it is.
type Change struct {
	// Subdomain is the owner's own subdomain, or "" for the default.
	Subdomain *string
	Access    *string
}

// Update changes the preview's subdomain or access. Audited as
// preview.update.
func (s *Service) Update(ctx context.Context, id string, c Change) (Preview, error) {
	if s.Domain() == "" {
		return Preview{}, ErrDisabled
	}
	before, v, err := s.Get(ctx, id)
	if err != nil {
		return Preview{}, err
	}
	if slices.Contains(gone, v.State) {
		return Preview{}, ErrState
	}
	pol, err := s.PolicyOf(ctx, v)
	if err != nil {
		return Preview{}, err
	}
	p := before
	if c.Access != nil {
		if p.Access, err = chooseAccess(pol, *c.Access); err != nil {
			return Preview{}, err
		}
	}
	if c.Subdomain != nil {
		p.Subdomain, p.Custom = *c.Subdomain, *c.Subdomain != ""
		if p.Subdomain, err = subdomainFor(p, v); err != nil {
			return Preview{}, err
		}
	}
	err = s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		if err := dropTerminated(ctx, tx); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE previews SET subdomain = ?, custom = ?, access = ? WHERE id = ?`,
			p.Subdomain, p.Custom, p.Access, p.ID)
		if err != nil {
			return insertErr(err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "preview.update", Target: target(p, v), Before: view(before),
			After: view(p), Details: map[string]any{"vm_id": v.ID, "vm": v.Name}}); err != nil {
			return err
		}
		return record(s.entry(ctx, v, "preview.update", fmt.Sprintf("preview of port %d changed (%s)", p.Port, pol.effective(p.Access))))
	})
	if err != nil {
		return Preview{}, err
	}
	s.changed(p.ID, before.Subdomain, p.Subdomain)
	return s.fill(p, pol), nil
}

// Remove removes the preview. Audited as preview.remove.
func (s *Service) Remove(ctx context.Context, id string) error {
	p, v, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	err = s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM previews WHERE id = ?`, p.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "preview.remove", Target: target(p, v), Before: view(p),
			Details: map[string]any{"vm_id": v.ID, "vm": v.Name}}); err != nil {
			return err
		}
		return record(s.entry(ctx, v, "preview.remove", fmt.Sprintf("preview of port %d removed", p.Port)))
	})
	if err != nil {
		return err
	}
	s.changed(p.ID, p.Subdomain)
	return nil
}

// Authorized records that the user opened a private preview from their
// UI session (preview.authorize), which is when the preview's host gets
// its cookie. A user's openings of one preview are recorded once in
// authorizeEvery: a browser comes back for a cookie whenever it has
// none, and a page that makes it do so over and over would fill the log.
func (s *Service) Authorized(ctx context.Context, p Preview, v vms.VM) error {
	key, now := audit.ActorFrom(ctx).ID+"\x00"+p.ID, s.clock.Now()
	s.mu.Lock()
	last, seen := s.authorized[key]
	if seen && now.Sub(last) < authorizeEvery {
		s.mu.Unlock()
		return nil
	}
	if len(s.authorized) >= maxRoutes {
		clear(s.authorized)
	}
	s.authorized[key] = now
	s.mu.Unlock()
	err := s.rec.Record(ctx, audit.Entry{Action: "preview.authorize", Target: target(p, v),
		Details: map[string]any{"vm_id": v.ID, "vm": v.Name, "subdomain": p.Subdomain}})
	if err != nil {
		s.mu.Lock()
		delete(s.authorized, key)
		s.mu.Unlock()
	}
	return err
}

// authorizeEvery is how often one user's opening of one private
// preview is audited.
const authorizeEvery = 10 * time.Minute

// CanView reports whether the user may open the server's private
// previews as its owner or an admin. Service.CanView adds the users the
// server is shared with.
func CanView(userID string, admin bool, v vms.VM) bool {
	return admin || (userID != "" && v.OwnerID == userID)
}

// CanView reports whether the user may open the server's private
// previews: its owner, admins, and the users it is shared with
// (§7.17.1), whatever their grant holds.
func (s *Service) CanView(ctx context.Context, userID string, admin bool, v vms.VM) (bool, error) {
	if CanView(userID, admin, v) {
		return true, nil
	}
	if s.shared == nil || userID == "" {
		return false, nil
	}
	return s.shared(ctx, userID, v.ID)
}
