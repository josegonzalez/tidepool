package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// EnrollOptions make an Agent a registered host's (PRD §7.35.1): it
// exchanges a host join token at /agent/enroll instead of a server's at
// /agent/join.
type EnrollOptions struct {
	// Name is the host's name in Tidepool, and Hostname, OS and Arch
	// are the facts its labels come from.
	Name, Hostname, OS, Arch string
	// FixedToken says the join token can't change while the agent runs,
	// as one read from standard input or a prompt, so Run returns once
	// the control server refuses it rather than waiting for another. The
	// agent asks for it only when it needs to join: reading it again
	// after a restart finds nothing.
	FixedToken bool
	// Root reports whether the agent runs as root, which a host's sshd
	// settings need; by its effective user when nil.
	Root func() bool
}

// ErrNotHost means an agent that enrolls a host found the identity of a
// server in its state directory.
var ErrNotHost = errors.New("agent: the state directory holds a server's identity, not a host's; use another --state-dir")

// Why an agent doesn't enroll a host, before it sends the join token,
// which stays usable.
var (
	ErrNotRoot = errors.New("agent: enrolling a host needs root, which changes sshd's settings; the join token wasn't used")
	// ErrStateDir means the identity couldn't be kept.
	ErrStateDir = errors.New("agent: the state directory can't be written, so the host's identity would be lost; the join token wasn't used")
	// ErrAccounts means the files that name the accounts an agent made on
	// the host can't be read, so the control server couldn't keep them for
	// their users.
	ErrAccounts = errors.New("agent: reading which accounts Tidepool made on this host; the join token wasn't used")
	// ErrToken means the join token can't be read.
	ErrToken = errors.New("agent: reading the join token")
)

// OtherHostError means the machine is enrolled as another host than the
// join token's, or its state directory was copied from another machine.
type OtherHostError struct {
	// ID and Name are the host the state directory belongs to.
	ID, Name string
	// Cloned is set for a copied state directory.
	Cloned bool
}

func (e *OtherHostError) Error() string {
	host := e.ID
	if e.Name != "" {
		host = e.Name + " (" + e.ID + ")"
	}
	if e.Cloned {
		return "agent: the state directory is that of the host " + host + " on another machine, as after cloning a disk"
	}
	return "agent: this machine is enrolled as the host " + host + ", and the join token isn't for it"
}

// isHost reports whether id is a registered host's.
func isHost(id Identity) bool {
	who, err := pki.AgentIdentity(id.Leaf)
	return err == nil && who.Kind == pki.KindHost
}

// final reports whether err ends an enrolling agent's Run, since trying
// again can't mend it: the host needs another name, token or state
// directory.
func (a *Agent) final(err error) bool {
	if a.enroll == nil {
		return false
	}
	for _, e := range []error{ErrNotHost, ErrNotRoot, ErrStateDir, ErrAccounts, ErrToken} {
		if errors.Is(err, e) {
			return true
		}
	}
	if _, ok := errors.AsType[*OtherHostError](err); ok || (a.enroll.FixedToken && errors.Is(err, ErrNoJoinToken)) {
		return true
	}
	var ae *APIError
	if !errors.As(err, &ae) {
		return false
	}
	return ae.Code == "name_taken" || ae.Code == "token_name_taken" || ae.Code == "invalid_name" ||
		(a.enroll.FixedToken && (ae.Code == "invalid_token" || ae.Code == "token_kind"))
}

// enrollHost exchanges a host join token for the host's identity (POST
// /agent/enroll), without presenting any certificate. An agent that
// holds a host's identity names it, so only a token for that host is
// taken. It first checks what would lose the identity or keep the host
// from being used.
func (a *Agent) enrollHost(ctx context.Context, token string) (Identity, error) {
	o := a.enroll
	root := o.Root
	if root == nil {
		root = func() bool { return os.Geteuid() == 0 }
	}
	if !root() {
		return Identity{}, ErrNotRoot
	}
	rec := hostRecord{MachineID: a.machineID(), Token: tokenSum(token)}
	if a.cur != nil {
		// The record of the identity it has stays until it gets another.
		rec, _ = a.hostRecord()
	}
	err := os.MkdirAll(a.dir, 0o700)
	if err == nil {
		err = a.saveHostRecord(rec)
	}
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %w", ErrStateDir, err)
	}
	k, csr := newKey()
	accounts, err := a.boot.steps.madeAccounts()
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %w", ErrAccounts, err)
	}
	req := gen.AgentEnrollRequest{Token: token, Csr: csr, Name: o.Name, Os: o.OS, Arch: o.Arch, Hostname: o.Hostname}
	if a.cur != nil {
		host := hostID(*a.cur)
		req.HostId = &host
	}
	if len(accounts) > 0 {
		req.Accounts = &accounts
	}
	var c gen.AgentCertificate
	if err := a.post(ctx, "/agent/enroll", nil, req, &c); err != nil {
		return Identity{}, err
	}
	a.trust.save([]byte(c.Ca))
	id, err := identityFrom(k, []byte(c.Certificate))
	if err != nil {
		return Identity{}, err
	}
	rec = hostRecord{ID: c.Agent.Id, MachineID: a.machineID(), Token: tokenSum(token)}
	if c.Agent.Name != nil {
		rec.Name = *c.Agent.Name
	}
	if err := a.saveHostRecord(rec); err != nil {
		a.log.Warn("agent: saving what the host enrolled as failed", slog.String("error", err.Error()))
	}
	return id, nil
}

// hostRecordName is the file of the state directory that says what a
// host enrolled as.
const hostRecordName = "host.json"

// hostRecord is what a host enrolled as, on which machine, and the
// SHA-256 of the last join token it used, so the agent can tell a copied
// state directory and a new token.
type hostRecord struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	MachineID string `json:"machine_id,omitempty"`
	Token     string `json:"token_sha256,omitempty"`
}

func tokenSum(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// hostRecord reads the record, false when there is none to read.
func (a *Agent) hostRecord() (hostRecord, bool) {
	var r hostRecord
	b, err := os.ReadFile(filepath.Join(a.dir, hostRecordName))
	return r, err == nil && json.Unmarshal(b, &r) == nil
}

func (a *Agent) saveHostRecord(r hostRecord) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeFile(a.dir, hostRecordName, b)
}

// machineID is systemd's id of the machine, "" where there is none.
func (a *Agent) machineID() string {
	b, _ := a.boot.steps.sys.ReadFile("/etc/machine-id")
	return strings.TrimSpace(string(b))
}

// hostID is the id of the host a host's certificate names.
func hostID(id Identity) string {
	who, _ := pki.AgentIdentity(id.Leaf)
	return who.ID
}

// checkEnrolled checks, once, an enrolling agent that already holds a
// host's identity. A state directory copied from another machine is
// refused, as two machines would take turns as one host. A join token
// file with a token the host didn't enroll with enrolls the host again
// when the token is for this host, and is refused when it is for another;
// one the control server doesn't take, as one used up, is ignored. A
// token on standard input isn't read, since nothing needs it.
func (a *Agent) checkEnrolled(ctx context.Context) error {
	if a.enroll == nil || a.cur == nil || a.checked {
		return nil
	}
	id := hostID(*a.cur)
	rec, ok := a.hostRecord()
	if rec.ID != id {
		// Without a record of this identity there is nothing to compare.
		rec, ok = hostRecord{ID: id}, false
	}
	if now := a.machineID(); ok && rec.MachineID != "" && now != "" && now != rec.MachineID {
		return &OtherHostError{ID: id, Name: rec.Name, Cloned: true}
	}
	if a.enroll.FixedToken {
		a.checked = true
		if !a.clock.Now().Before(a.cur.Leaf.NotAfter) {
			return nil
		}
		a.log.Info("agent: this machine is already enrolled, so no join token is read", slog.String("host", id), slog.String("name", rec.Name))
		return nil
	}
	token, err := a.token()
	if err != nil || token == "" || (ok && tokenSum(token) == rec.Token) {
		a.checked = true
		return nil
	}
	actx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	next, err := a.enrollHost(actx, token)
	ae, refused := errors.AsType[*APIError](err)
	switch {
	case err == nil:
		a.checked = true
		a.keep(next)
		a.log.Info("agent: enrolled this host again", slog.String("host", id), slog.String("name", rec.Name))
	case refused && ae.Code == "already_enrolled":
		// The token may be to enroll the machine anew.
		if err := a.departed(ctx, *a.cur); err != nil {
			return err
		}
		return &OtherHostError{ID: id, Name: rec.Name}
	case refused && (ae.Code == "invalid_token" || ae.Code == "token_kind"):
		// Not sent again at the next start.
		a.checked = true
		rec.Token = tokenSum(token)
		if err := a.saveHostRecord(rec); err != nil {
			a.log.Warn("agent: saving what the host enrolled as failed", slog.String("error", err.Error()))
		}
		a.log.Warn("agent: the control server refused the join token; going on as the host this machine is enrolled as",
			slog.String("host", id), slog.String("error", err.Error()))
	default:
		// Tried again at the next connection.
		a.log.Warn("agent: the new join token couldn't be checked", slog.String("error", err.Error()))
	}
	return nil
}

// forgetServer drops what an agent of a server kept in the state
// directory, so none of it applies to a registered host: the offline
// action, which would power the host off, the direct sessions' settings,
// that sshd is the agent's to start, and what became of its reloads.
func (a *Agent) forgetServer() {
	a.off.set(nil)
	a.direct.forget()
	for _, f := range []string{offlineFile, directStateName, sshdConfigured, sshdUntoldName, sshdToldName, sshdFirstName} {
		if err := os.Remove(filepath.Join(a.dir, f)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			a.log.Warn("agent: removing a server's settings failed; they are ignored", slog.String("file", f), slog.String("error", err.Error()))
		}
	}
	a.sshd.mu.Lock()
	defer a.sshd.mu.Unlock()
	a.sshd.steps.lowerLimit(context.Background())
}

// forHost reports whether the agent is a registered host's: it holds a
// host's identity, or enrolls one without holding any.
func (a *Agent) forHost() bool {
	id, err := loadIdentity(a.dir)
	if a.cur != nil {
		id, err = *a.cur, nil
	}
	if err != nil {
		return a.enroll != nil
	}
	return isHost(id)
}

// isServer reports whether the agent is a server's, whose sshd it keeps
// running and has read its settings (sshdSupervisor). A registered host's is
// started by the host alone, and read only what a plan checked (keepsClosed).
// While the identity can't be read, as for a permission, it waits, until ctx
// ends: identity tries again too, and may find a host's.
func (a *Agent) isServer(ctx context.Context) bool {
	for a.enroll == nil && ctx.Err() == nil {
		id, err := loadIdentity(a.dir)
		if err == nil || errors.Is(err, errNoIdentity) || errors.Is(err, errBadIdentity) {
			// Without one it joins as a server.
			return err != nil || !isHost(id)
		}
		a.sleep(ctx, sshdCheckEvery)
	}
	return false
}

// hostWork is what a registered host's agent does while a tunnel is
// open, in place of tunnelWork: it sends heartbeats, and reads the
// host's plan and applies the keys it names, at once, each time the
// control server opens a refresh stream (§8.7.4) and every planEvery,
// until ctx ends. With each plan it asks sshd which host keys it uses and
// reports them (§7.11.7), when the control server takes them (keys). It
// takes none of a server's bootstrap steps. The users' own accounts are
// made and ended as the control server asks (guest.go).
func (a *Agent) hostWork(ctx context.Context, id Identity, keys bool) {
	a.trustSaid, a.enforceSaid, a.namesRefused = "", "", time.Time{}
	a.logins.opened()
	// The accounts ended before are swept again (§7.35.3).
	swept := make(chan struct{})
	go func() { a.sweepGuests(ctx); close(swept) }()
	defer func() { <-swept }()
	uploaded := make(chan struct{})
	go func() { a.direct.upload(ctx, a.directSender(&id.Cert)); close(uploaded) }()
	defer func() { <-uploaded }()
	plans := make(chan gen.AgentHeartbeatPlan, 1)
	beating := make(chan struct{})
	go func() { a.heartbeats(ctx, gen.AgentHeartbeatPlan{}, plans); close(beating) }()
	defer func() { <-beating }()
	every := a.clock.NewTicker(planEvery)
	defer every.Stop()
	wait := Backoff{Min: a.backoff.Min, Max: a.backoff.Max, Rand: a.backoff.Rand}
	interval := 0
	for {
		var retry <-chan time.Time
		rctx, cancel := context.WithTimeout(ctx, attemptTimeout)
		var p gen.AgentHostPlan
		err := a.do(rctx, http.MethodGet, "/agent/bootstrap", &id.Cert, nil, &p, maxPlan)
		cancel()
		switch {
		case err == nil:
			wait.Reset()
			soon := a.applyHostPlan(ctx, id, p)
			if !a.reportHostKeys(ctx, keys) || soon {
				retry = a.clock.After(hostKeysRetry)
			}
			if p.Heartbeat.IntervalSeconds != interval {
				interval = p.Heartbeat.IntervalSeconds
				select {
				case plans <- p.Heartbeat:
				case <-ctx.Done():
				}
			}
		case ctx.Err() == nil:
			d := wait.Next()
			a.log.Warn("agent: reading the host's plan failed; trying again", slog.String("error", err.Error()), slog.String("wait", d.String()))
			retry = a.clock.After(d)
		}
		select {
		case <-ctx.Done():
			return
		case <-a.refresh:
		case <-every.C():
		case <-retry:
		}
	}
}

// hostKeysRetry is how long after sshd couldn't say which host keys it uses
// the agent asks again.
const hostKeysRetry = time.Minute

// reportHostKeys reports the host keys that the host's sshd uses, when
// the control server takes them. It is false when sshd can't say which.
func (a *Agent) reportHostKeys(ctx context.Context, takes bool) bool {
	if !takes {
		return true
	}
	tctx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	files, err := steps{sys: a.boot.steps.sys, stateDir: a.dir, clock: a.clock}.sshdKeyFiles(tctx)
	if ctx.Err() != nil {
		return true
	}
	if err != nil {
		// Reporting others than sshd uses would block the host.
		a.log.Warn("agent: sshd can't say which host keys it uses; keeping those it said before", slog.String("error", err.Error()))
	}
	a.keys.use(files)
	return err == nil
}

// applyHostPlan takes the keys a host's plan names: the TLS CA bundle
// the agent trusts, and the SSH CA's keys sshd does. What fails is tried
// again with the next plan. Then it has sshd take only certificates that name
// the host (applyNames), and enforces how users log in (enforce). It is true
// when the plan should be read again soon.
func (a *Agent) applyHostPlan(ctx context.Context, id Identity, p gen.AgentHostPlan) (soon bool) {
	a.trust.save([]byte(p.CaBundle))
	tctx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	// Without the sshd supervisor: on a registered host the agent never
	// installs or starts sshd.
	s := steps{sys: a.boot.steps.sys, stateDir: a.dir, clock: a.clock, logins: hostLogins{mode: string(p.LoginMode), own: p.OwnLogins},
		unchecked: p.Enforcement == gen.AgentHostPlanEnforcementDirectAllowed}
	if p.CertificateName != nil {
		s.names = nameCommand(*p.CertificateName)
	}
	a.hostSettings.Lock()
	defer a.hostSettings.Unlock()
	if s.loaded() {
		s.readBefore = s.settingsStamp()
	}
	report := func(string) {}
	seen := s.seeStart()
	defer func() { a.lookEnd(tctx, s, seen, report) }()
	if err := s.seeOpened(tctx, func(ctx context.Context) error { return a.probeHost(ctx, p.HostKeys, true) }); err != nil {
		a.log.Warn("agent: couldn't look whether the host was opened", slog.String("error", err.Error()))
	}
	dropped, err := s.dropUnknown(tctx)
	if err != nil {
		a.log.Error("agent: couldn't take a setting that an installed sshd doesn't know out of sshd's settings", slog.String("error", err.Error()))
	}
	did, err := s.hostTrust(tctx, p.SshCaKeys)
	matchCA, warning, exempted := "", "", ""
	if err == nil {
		matchCA, err = s.matchCA()
	}
	if err == nil {
		exempted, warning = s.hostExempt(tctx)
	}
	why := a.hostSSHD(tctx, p.GatewaySshd)
	if p.GatewaySshd && why == "" {
		// sshd's listener, which the warning is about, isn't the way in.
		warning = ""
	}
	if ctx.Err() != nil {
		// Cut short by the tunnel's end, which says nothing of sshd. The
		// next tunnel starts over.
		return false
	}
	if dropped != "" {
		a.log.Warn("agent: " + dropped)
	}
	if warning != "" && warning != a.warned {
		a.log.Warn("agent: " + warning)
	}
	a.warned = warning
	if why != "" {
		// The reason is in the log already.
		warning = strings.TrimPrefix(warning+"; "+why, "; ")
	}
	report = func(unread string) {
		if p.GatewaySshd && why == "" {
			// The gateway's own sshd reads the settings each time.
			unread = ""
		}
		say := warning
		if unread != "" {
			if unread != a.unread {
				a.log.Warn("agent: " + unread)
			}
			// First, since the control server keeps only so much. It asks for
			// the reload with more care.
			say = strings.TrimSuffix(unread+"; "+strings.Replace(warning, exemptUnread+exemptReload, exemptUnread, 1), "; ")
		}
		a.unread = unread
		if err == nil {
			a.reportTrust(matchCA, say, nil)
		}
	}
	if err == nil {
		report(a.unread)
	} else {
		a.reportTrust(matchCA, warning, err)
	}
	defer a.enforce(tctx, s, id, p, err == nil && matchCA == "")
	if err != nil {
		msg, output := details(err)
		a.log.Error("agent: having sshd trust the SSH CA failed; trying again with the next plan", slog.String("error", msg),
			slog.String("output", output))
		soon := a.applyDirect(tctx, s, id, noDirect(p.Direct))
		return a.untrustedNames(ctx, s, id, err) || soon
	}
	for _, d := range []string{did, exempted} {
		if d != "" {
			a.log.Info("agent: " + d)
		}
	}
	soon = a.applyNames(tctx, s, id)
	return a.applyDirect(tctx, s, id, p.Direct) || soon
}

// lookEnd reports at a plan's end, after the steps that may have sshd read
// its settings, whether that of an open host may not have. What a closed
// host's hasn't read, onlyInForce reports.
func (a *Agent) lookEnd(ctx context.Context, s steps, start sshdSeen, report func(unread string)) {
	runs, err := s.seeEnd(start)
	if err != nil && !a.unseen {
		a.log.Warn("agent: couldn't note which settings sshd has read", slog.String("error", err.Error()))
	}
	a.unseen = err != nil
	closed, err := s.closed()
	if err != nil || ctx.Err() != nil {
		return
	}
	unread := ""
	if len(runs) > 0 && !closed {
		unread = s.unreadWarning(ctx, runs)
	}
	report(unread)
}

// maxWhy is the most that hostSSHD says of a reason.
const maxWhy = 500

// hostSSHD has the gateway's connections go to an sshd of their own when
// the host's profile says so (on), or else takes away what was set up for
// that. It returns why they don't, tried with a connection.
func (a *Agent) hostSSHD(ctx context.Context, on bool) string {
	own := a.direct.gateway.own
	a.ownSSHD.Store(on)
	if !on {
		if err := own.remove(ctx); err != nil {
			a.log.Warn("agent: taking away the listener of the gateway's own failed; trying again with the next plan", slog.String("error", err.Error()))
		}
		return ""
	}
	c, err := own.dial(ctx)
	if err != nil {
		return "gateway_sshd has no effect, so users of the host can keep the gateway out by filling its sshd with connections, and it gets in only where that sshd listens on 127.0.0.1:22: " + keepEnd(err.Error(), maxWhy)
	}
	_ = c.Close()
	return ""
}

// reportTrust tells the control server what keeps sshd from following
// the SSH CA's keys, or that nothing does, but for the logins of a Match
// block that names the file matchCA, and warning, what may keep the
// gateway out of a host whose sshd's settings follow them: once on each tunnel, since the
// control server may have missed what changed without one, and when it
// changes, so an admin sees that a rotation doesn't reach the host.
func (a *Agent) reportTrust(matchCA, warning string, err error) {
	msg, output := matchCA, ""
	if err != nil {
		msg, output = details(err)
	}
	b := fit(tunnel.MaxHostTrustBody, msg, output, func(text string) any {
		if err != nil {
			return gen.AgentHostTrustMessage{Error: text}
		}
		return gen.AgentHostTrustMessage{MatchCa: text, Warning: warning}
	})
	if string(b) != a.trustSaid && a.out.sendRaw(tunnel.MessageHostTrust, b) {
		a.trustSaid = string(b)
	}
}
