package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/directsession"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/recording"
)

// Direct sessions (§7.12, §7.13.4): the agent writes the owner's keys,
// each forced through `tidepool session-record`, to the file sshd reads
// for the account (AuthorizedKeysFile), serves the recorders over its
// socket, keeps what they record in its spool, and sends it to the
// control server while its tunnel is open.
const (
	// AuthorizedKeysDir holds each account's keys for direct access,
	// which sshd reads (AuthorizedKeysFile ...%u); keys in a user's home
	// don't log in.
	AuthorizedKeysDir = "/etc/ssh/tidepool_authorized_keys"
	// DefaultExecutable is the agent's binary when it can't tell.
	DefaultExecutable = "/usr/local/bin/tidepool"
	// directStateName keeps what the last plan said for direct sessions,
	// so they're recorded while the control server can't be reached.
	directStateName = "direct.json"
	// spoolDirName is the spool's folder in the state directory.
	spoolDirName = "sessions"
	// uploadEvery is how often the agent sends what its spool holds
	// while a session is open.
	uploadEvery = 5 * time.Second
	// maxPiece is the most of a recording one request sends.
	maxPiece = 1 << 20
	// sweepEvery is how often the agent ends spooled sessions no
	// recorder holds, as one whose end couldn't be saved.
	sweepEvery = time.Minute
)

// directConfig is what the agent records direct sessions with.
type directConfig struct {
	ServerID string `json:"server_id"`
	Login    string `json:"login"`
	UID      int    `json:"uid"`
	Policy   string `json:"policy"`
}

// directSessions records the server's direct sessions.
type directSessions struct {
	sys      System
	stateDir string
	self     string
	socket   string
	clock    clock.Clock
	log      *slog.Logger
	backoff  Backoff
	// gateway keeps which of sshd's connections are the gateway's.
	gateway *gatewayConns
	// applying is held while a plan is applied, and by settle. Only under
	// it does a revocation start.
	applying sync.Mutex
	// ending waits for the revocations under way.
	ending sync.WaitGroup
	// homeNotice, when set, is the line written into each new direct
	// session, "" for none, as a temporary home's warning (§7.9.6).
	homeNotice func() string

	mu  sync.Mutex
	cfg directConfig
	// allowed is each direct key's options, by fingerprint, as last
	// written; srv serves the recorders.
	allowed map[string]string
	srv     *directsession.Server

	spool *recording.Spool
	// ready is closed once spool is open.
	ready chan struct{}
	kick  chan struct{}
	// sent is what the control server has of each spooled session.
	sent map[string]*sentState
	// swept is when the uploader last swept the spool.
	swept time.Time
}

// sentState is what the control server has of a spooled session.
type sentState struct {
	id   string
	size int64
	// stopped is set once the recording can't be sent any further, so
	// it ends incomplete.
	stopped bool
}

func newDirectSessions(sys System, stateDir, self, socket string, c clock.Clock, log *slog.Logger, b Backoff) *directSessions {
	if self == "" {
		self = DefaultExecutable
	}
	d := &directSessions{sys: sys, stateDir: stateDir, self: self, socket: socket, clock: c, log: log, backoff: b,
		kick: make(chan struct{}, 1), ready: make(chan struct{}), sent: map[string]*sentState{}, gateway: newGatewayConns(sys, c, log)}
	if b, err := os.ReadFile(filepath.Join(stateDir, directStateName)); err == nil { //nolint:gosec // G304: the agent's own state folder
		_ = json.Unmarshal(b, &d.cfg)
	}
	d.allowed = d.written(d.cfg.Login)
	return d
}

// written is each key's options in the keys an earlier agent wrote for
// login, by fingerprint, so a key taken away while no agent ran ends the
// sessions opened meanwhile once the plan is read. nil when there is no
// file.
func (d *directSessions) written(login string) map[string]string {
	if !loginRE.MatchString(login) {
		return nil
	}
	b, err := d.sys.ReadFile(AuthorizedKeysDir + "/" + login)
	if err != nil {
		return nil
	}
	allowed := map[string]string{}
	for line := range strings.Lines(string(b)) {
		pub, _, opts, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			continue
		}
		var keep []string
		for _, o := range opts {
			if !strings.HasPrefix(o, "command=") {
				keep = append(keep, o)
			}
		}
		allowed[ssh.FingerprintSHA256(pub)] = strings.Join(keep, ",")
	}
	return allowed
}

// forget drops the settings an earlier agent kept.
func (d *directSessions) forget() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cfg, d.allowed = directConfig{}, nil
}

func (d *directSessions) config() directConfig {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cfg
}

// changed wakes the uploader.
func (d *directSessions) changed() {
	select {
	case d.kick <- struct{}{}:
	default:
	}
}

// apply takes what a plan says for direct sessions: the recording policy
// and the account, kept in the state directory, and the owner's keys,
// written for sshd, none when the template doesn't allow direct access.
func (d *directSessions) apply(p gen.AgentBootstrap, serverID string) {
	d.applying.Lock()
	defer d.applying.Unlock()
	policy := recording.PolicyOutput
	if p.Recording != nil {
		policy = string(*p.Recording)
	}
	cfg := directConfig{ServerID: serverID, Login: p.Account.Login, UID: p.Account.Uid, Policy: policy}
	d.mu.Lock()
	d.cfg = cfg
	d.mu.Unlock()
	if b, err := json.Marshal(cfg); err == nil {
		if err := writeFile(d.stateDir, directStateName, b); err != nil {
			d.log.Error("agent: saving the direct session settings", slog.String("error", err.Error()))
		}
	}
	var keys []string
	if p.DirectKeys != nil {
		keys = *p.DirectKeys
	}
	if len(keys) > 0 {
		// A key logs in only to an account whose login shell runs the
		// recorder first; an account the account step hasn't made yet
		// gets its keys once it has (steps.accountReady).
		err := loginShell{sys: d.sys, self: d.self}.ensure(context.Background(), cfg.Login)
		if err != nil {
			if !errors.Is(err, errNoAccount) {
				d.log.Error("agent: setting the login shell for direct access; no key logs in", slog.String("error", err.Error()))
			}
			keys = nil
		}
	}
	opts := "restrict,pty"
	if p.DirectPortForwarding != nil && *p.DirectPortForwarding {
		opts += ",port-forwarding"
	}
	if p.DirectAgentForwarding != nil && *p.DirectAgentForwarding {
		opts += ",agent-forwarding"
	}
	allowed, err := d.writeKeys(cfg.Login, keys, opts)
	if err != nil {
		d.log.Error("agent: writing the keys for direct access", slog.String("error", err.Error()))
		return
	}
	d.endChanged(allowed, cfg.Login, cfg.UID)
}

// settle has the plan being applied and the revocations under way end
// before another process takes the agent's place, which wouldn't know of
// them, and holds back the next plan's until release. It waits at most
// endFor, as long as a revocation takes.
func (d *directSessions) settle() (release func()) {
	settled := make(chan struct{})
	go func() {
		d.applying.Lock()
		d.ending.Wait()
		close(settled)
	}()
	select {
	case <-settled:
	case <-d.clock.After(endFor):
		d.log.Warn("agent: restarting before the direct sessions whose access was taken away have ended")
	}
	return func() {
		go func() { <-settled; d.applying.Unlock() }()
	}
}

// endChanged ends every open direct session of the account when access
// was taken away: a key deleted (the owner disabled or unlinked leaves
// none) or a forwarding option lost, as the gateway closes a user's
// connections. Sessions are told apart only by the caller's uid, which
// the user can't forge, so a deleted key ends the owner's other direct
// sessions too. allowed is each key's options, by fingerprint.
func (d *directSessions) endChanged(allowed map[string]string, login string, uid int) {
	d.mu.Lock()
	prev, srv := d.allowed, d.srv
	d.allowed = allowed
	d.mu.Unlock()
	if prev == nil || !revoked(prev, allowed) {
		return
	}
	n := 0
	if srv != nil {
		n = srv.End(uid, revokedMsg)
	}
	// Sessions an earlier agent left for this one aren't resumed.
	select {
	case <-d.ready:
		n += d.spool.EndHeld(login)
	default:
	}
	// A connection that only forwards, or the channels a recorder left,
	// end with the account's sshd connections; the gateway's stay.
	v := d.gateway.revoke(login, uid)
	// What sshd was still starting ends in the background: the plan, the
	// heartbeats and the next revocation don't wait for it.
	d.ending.Go(func() {
		r := v.finish()
		if n > 0 || r.ended > 0 {
			d.log.Info("agent: ended direct sessions whose access was taken away", slog.Int("sessions", n),
				slog.Int("processes", r.ended))
		}
		if r.unsure > 0 {
			d.log.Warn("agent: ended sshd processes that may have been the gateway's, as the agent couldn't tell",
				slog.Int("processes", r.unsure))
		}
		if r.left > 0 {
			d.log.Warn("agent: sshd processes whose access was taken away haven't ended yet", slog.Int("processes", r.left))
		}
	})
}

// revoked reports whether a key of prev is gone from now, or lost an
// option it had.
func revoked(prev, now map[string]string) bool {
	for fp, o := range prev {
		n, ok := now[fp]
		if !ok {
			return true
		}
		have := strings.Split(n, ",")
		for opt := range strings.SplitSeq(o, ",") {
			if !slices.Contains(have, opt) {
				return true
			}
		}
	}
	return false
}

// revokedMsg is what a direct session ended for a revocation sees.
const revokedMsg = "access to this server was changed or taken away, so the session ended"

// writeKeys writes an account's keys for direct access, each forced
// through the session recorder with opts, and returns each key's options
// by fingerprint.
func (d *directSessions) writeKeys(login string, keys []string, opts string) (map[string]string, error) {
	if !loginRE.MatchString(login) {
		return nil, fmt.Errorf("the login %q isn't one the agent writes", login)
	}
	if strings.ContainsAny(d.self, "\" \t\n\\") {
		return nil, fmt.Errorf("the agent's path %q can't be named in authorized_keys", d.self)
	}
	allowed := map[string]string{}
	var b strings.Builder
	b.WriteString("# Managed by the Tidepool agent: direct logins, each recorded (PRD §7.12).\n")
	for _, k := range keys {
		pub, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(k))
		if err != nil || len(strings.TrimSpace(string(rest))) != 0 {
			d.log.Warn("agent: skipped a key for direct access that doesn't parse")
			continue
		}
		fp := ssh.FingerprintSHA256(pub)
		if _, dup := allowed[fp]; dup {
			continue
		}
		fmt.Fprintf(&b, "%s,command=\"%s\" %s", opts, directsession.RecorderCommand(d.self), ssh.MarshalAuthorizedKey(pub))
		allowed[fp] = opts
	}
	if err := d.sys.MkdirAll(AuthorizedKeysDir, 0o755); err != nil {
		return nil, err
	}
	path := AuthorizedKeysDir + "/" + login
	if old, err := d.sys.ReadFile(path); err == nil && string(old) == b.String() {
		return allowed, nil
	}
	return allowed, d.sys.WriteFile(path, []byte(b.String()), 0o644)
}

// openSpool makes the spool and closes what an agent that stopped left
// open in it.
func (d *directSessions) openSpool() error {
	sp, err := recording.NewSpool(recording.SpoolOptions{Dir: filepath.Join(d.stateDir, spoolDirName),
		Policy: func() string { return d.config().Policy }, Changed: d.changed, ResumeWindow: directsession.DefaultResumeWindow,
		Clock: d.clock, Logger: d.log})
	if err != nil {
		return err
	}
	if err := sp.Recover(); err != nil {
		return err
	}
	d.spool = sp
	close(d.ready)
	return nil
}

// run serves the session recorders until ctx ends. A spool or a socket
// it can't make is logged: the recorders then refuse every direct
// session.
// notice writes msg into the server's direct sessions, as a warning
// before its idle or lifetime action (§7.22), through the recorders,
// which own their terminals: never to every terminal on the machine.
func (d *directSessions) notice(msg string) {
	d.mu.Lock()
	srv := d.srv
	d.mu.Unlock()
	if srv == nil {
		return
	}
	if n := srv.Notify(msg); n > 0 {
		d.log.Info("agent: wrote a notice into direct sessions", slog.Int("sessions", n))
	}
}

func (d *directSessions) run(ctx context.Context) {
	if err := d.openSpool(); err != nil {
		d.log.Error("agent: opening the spool of direct sessions; they are refused", slog.String("error", err.Error()))
		return
	}
	srv, err := directsession.NewServer(directsession.ServerOptions{Path: d.socket, Taps: d.spool,
		ServerID: func() string { return d.config().ServerID },
		Accounts: func() []directsession.Account {
			c := d.config()
			if c.Login == "" || c.ServerID == "" {
				return nil
			}
			return []directsession.Account{{Login: c.Login, UID: c.UID}}
		}, Notice: d.homeNotice, Logger: d.log, Clock: d.clock})
	if err == nil {
		err = srv.Listen()
	}
	if err != nil {
		d.log.Error("agent: serving the direct session recorders; direct sessions are refused", slog.String("error", err.Error()))
		return
	}
	d.mu.Lock()
	d.srv = srv
	d.mu.Unlock()
	srv.Serve(ctx)
}

// sweep ends, at most every sweepEvery, the spooled sessions no recorder
// holds, as one whose end couldn't be saved when the disk was full, so
// they can be sent.
func (d *directSessions) sweep() {
	now := d.clock.Now()
	if !d.swept.IsZero() && now.Sub(d.swept) < sweepEvery {
		return
	}
	d.swept = now
	if n := d.spool.Sweep(); n > 0 {
		d.log.Warn("agent: ended direct sessions no recorder held", slog.Int("sessions", n))
	}
}

// requester sends requests to the control server with the agent's
// certificate: Agent.doRaw.
type requester func(ctx context.Context, method, path string, ctype string, body []byte, out any) error

// upload sends the spool to the control server until ctx ends: at once,
// whenever a session starts or ends, and every uploadEvery while
// sessions are spooled.
func (d *directSessions) upload(ctx context.Context, send requester) {
	// The spool is opened when the agent starts; one that can't be has
	// nothing to send.
	select {
	case <-ctx.Done():
		return
	case <-d.ready:
	}
	t := d.clock.NewTicker(uploadEvery)
	defer t.Stop()
	for {
		wait, err := d.uploadOnce(ctx, send)
		if err != nil && ctx.Err() == nil {
			if wait <= 0 {
				wait = d.backoff.Next()
			}
			d.log.Warn("agent: sending direct sessions failed; trying again", slog.String("error", err.Error()),
				slog.String("wait", wait.String()))
			timer := d.clock.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C():
			}
			continue
		}
		d.backoff.Reset()
		select {
		case <-ctx.Done():
			return
		case <-d.kick:
		case <-t.C():
		}
	}
}

// uploadOnce sends what the spool holds, oldest first. It returns the
// first error that should stop it for now, with how long the control
// server asked it to wait.
func (d *directSessions) uploadOnce(ctx context.Context, send requester) (time.Duration, error) {
	d.sweep()
	list, err := d.spool.List()
	if err != nil {
		return 0, err
	}
	for _, e := range list {
		if err := d.uploadEntry(ctx, send, e); err != nil {
			var ae *APIError
			if errors.As(err, &ae) {
				return ae.RetryAfter, err
			}
			return 0, err
		}
	}
	return 0, nil
}

// uploadEntry sends one spooled session: its start, the rest of its
// recording, and, once it has ended, its end, after which it leaves the
// spool.
func (d *directSessions) uploadEntry(ctx context.Context, send requester, e recording.SpoolEntry) error {
	st := d.sent[e.ID]
	if st == nil {
		var out gen.AgentSession
		in := gen.AgentSessionStart{Ref: e.ID, Kind: gen.AgentSessionStartKind(e.Kind), Login: e.Login, Pty: e.PTY,
			StartedAt: e.StartedAt, Command: optional(e.Command), ClientAddr: optional(e.ClientAddr),
			KeyFingerprint: optional(e.KeyFingerprint)}
		b, _ := json.Marshal(in)
		err := send(ctx, http.MethodPost, "/agent/sessions", "application/json", b, &out)
		if dropped(err) {
			d.log.Warn("agent: the control server won't take a direct session; dropping it", slog.String("session", e.ID),
				slog.String("error", err.Error()))
			return d.drop(e.ID)
		}
		if err != nil {
			return err
		}
		st = &sentState{id: out.Id, size: out.RecordingSize}
		d.sent[e.ID] = st
	}
	if e.Recorded && !st.stopped {
		if err := d.sendRecording(ctx, send, e, st); err != nil {
			return err
		}
	}
	if e.End == nil {
		return nil
	}
	return d.sendEnd(ctx, send, e, st)
}

// sendRecording sends the recording from where the control server's
// copy ends, a piece at a time.
func (d *directSessions) sendRecording(ctx context.Context, send requester, e recording.SpoolEntry, st *sentState) error {
	f, err := os.Open(d.spool.CastPath(e.ID))
	if errors.Is(err, os.ErrNotExist) {
		st.stopped = true
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, maxPiece)
	limit := e.Sendable()
	for {
		piece := buf
		if limit >= 0 {
			// What lies past what the agent saved of an open session may
			// be cut when the session is resumed.
			piece = buf[:max(0, min(int64(len(buf)), limit-st.size))]
			if len(piece) == 0 {
				return nil
			}
		}
		n, err := f.ReadAt(piece, st.size)
		if n == 0 {
			if err == nil || errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		var out gen.AgentRecordingSize
		path := "/agent/recordings/" + url.PathEscape(st.id) + "?offset=" + strconv.FormatInt(st.size, 10)
		serr := send(ctx, http.MethodPost, path, "application/octet-stream", buf[:n], &out)
		var ae *APIError
		switch {
		case serr == nil:
			st.size = out.Size
		case errors.As(serr, &ae) && ae.Code == "offset_mismatch":
			// Ask where the control server's copy ends.
			delete(d.sent, e.ID)
			return serr
		case errors.As(serr, &ae) && (ae.Code == "recording_too_large" || ae.Code == "not_recorded" || ae.Code == "session_ended"):
			d.log.Warn("agent: the control server takes no more of a recording; it is incomplete", slog.String("session", e.ID),
				slog.String("code", ae.Code))
			st.stopped = true
			return nil
		case dropped(serr):
			// The session is gone: its end, refused too, drops it.
			st.stopped = true
			return nil
		default:
			return serr
		}
	}
}

// sendEnd reports a session's end, and drops it from the spool once the
// control server has it.
func (d *directSessions) sendEnd(ctx context.Context, send requester, e recording.SpoolEntry, st *sentState) error {
	x := e.End
	in := gen.AgentSessionEnd{EndedAt: x.At, Reason: gen.AgentSessionEndReason(x.Reason), ExitStatus: x.ExitStatus,
		BytesIn: x.BytesIn, BytesOut: x.BytesOut}
	if len(x.Files) > 0 || x.FilesIncomplete || x.FilesOmitted > 0 {
		files := make([]gen.TransferFile, len(x.Files))
		for i, f := range x.Files {
			files[i] = gen.TransferFile{Path: f.Path, Direction: gen.TransferFileDirection(f.Direction), SizeBytes: f.Size,
				TransferredBytes: f.Transferred, Outcome: gen.TransferFileOutcome(f.Outcome), Error: optional(f.Error)}
		}
		in.Files, in.FilesIncomplete, in.FilesOmitted = &files, &x.FilesIncomplete, &x.FilesOmitted
	}
	if e.Recorded {
		in.Recording = &gen.AgentRecordingResult{SizeBytes: x.Size, Sha256: x.SHA256, Incomplete: x.Incomplete || st.stopped}
	}
	b, _ := json.Marshal(in)
	err := send(ctx, http.MethodPost, "/agent/sessions/"+url.PathEscape(st.id)+"/end", "application/json", b, nil)
	var ae *APIError
	if err != nil && (!errors.As(err, &ae) || ae.Code != "session_ended") && !dropped(err) {
		return err
	}
	return d.drop(e.ID)
}

// drop removes a session from the spool.
func (d *directSessions) drop(id string) error {
	delete(d.sent, id)
	return d.spool.Remove(id)
}

// dropped reports whether the control server refused a session for good:
// it isn't valid, or the server or the session is gone.
func dropped(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && (ae.Status == http.StatusBadRequest || ae.Status == http.StatusNotFound ||
		ae.Status == http.StatusForbidden)
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// serverID is the id of the server the agent's certificate names.
func serverID(id Identity) string {
	if id.Leaf == nil {
		return ""
	}
	ident, err := pki.AgentIdentity(id.Leaf)
	if err != nil || ident.Kind != pki.KindVM {
		return ""
	}
	return ident.ID
}

// directSender is the requester of requests with the agent's certificate.
func (a *Agent) directSender(cert *tls.Certificate) requester {
	return func(ctx context.Context, method, path, ctype string, body []byte, out any) error {
		rctx, cancel := context.WithTimeout(ctx, attemptTimeout)
		defer cancel()
		return a.doRaw(rctx, method, path, cert, ctype, body, out, maxResponse)
	}
}
