// Package vmstest builds a vms.Service for tests: a fresh store, a fake
// clock, the Fake provider (or another), templates, enrollment and a job
// queue that isn't running, whose jobs a test runs one attempt at a time
// with Run.
package vmstest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/dotfiles"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/homecreds"
	"github.com/josegonzalez/tidepool/internal/homefiles"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/objstore"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/pki/pkitest"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/secretstores"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// Start is where the fake clock starts.
var Start = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

// Users the store holds: an admin, ada (u1), and a developer, bob (u2).
const (
	Ada = "u1"
	Bob = "u2"
)

// Env is a Service and what it is made of.
type Env struct {
	T        testing.TB
	Store    *store.Store
	Clock    *clock.Fake
	Config   *config.Config
	Fake     *providertest.Fake
	Recorder *audit.Recorder
	// Feed is the activity feed the Service records its lifecycle
	// entries on.
	Feed      *activity.Feed
	Queue     *jobs.Queue
	Providers *providers.Service
	Templates *templates.Service
	PKI       *pki.PKI
	Enroll    *enroll.Service
	// Quotas checks the Service's creates and starts (§7.21).
	Quotas  *quotas.Service
	Service *vms.Service
	// Ctx acts as ada.
	Ctx context.Context
	// Template is go-dev, on the Fake, with regions local and remote.
	Template templates.Template
	// Logs holds what the Service and Quotas log.
	Logs *logtest.Buffer
	// SyncPush answers the Service's requests for a server's agent to
	// push its sync home (§7.9.5); unset, there is no agent to ask.
	SyncPush func(ctx context.Context, vmID string) error
	// HomeCreds keeps the users' home credentials the Service's plans
	// carry (§7.9.6.1).
	HomeCreds *homecreds.Service

	// Homes are the users' home files and archives (§7.9.2.1).
	Homes *homefiles.Service
	// Secrets are the secret stores and the users' secret refs (§7.19).
	Secrets *secretstores.Service
	// ObjectStorageHTTP makes the Service's own object storage requests
	// on connections of its own: every httptest.Server closes
	// http.DefaultTransport's idle connections as its test ends, which
	// can fail a request of another test on that transport (#248).
	ObjectStorageHTTP *http.Client
	// HomeApply answers the Service's home applies, which fail when it
	// is nil, as for a server without a tunnel. Set it before the test
	// applies.
	HomeApply vms.HomeApplier
	// Dotfiles are the users' dotfiles settings (§7.20.1), and
	// DotfilesRun answers the Service's dotfiles runs, which fail when
	// it is nil, as for a server without a tunnel.
	Dotfiles    *dotfiles.Service
	DotfilesRun vms.DotfilesRunner
	// SecretsRefresh answers the Service's secrets refreshes, which fail
	// when it is nil, as for a server without a tunnel.
	SecretsRefresh vms.SecretsRefresher

	unmountMu sync.Mutex
	unmount   vms.Unmounter
}

// SetUnmount sets how the Service's servers' agents unmount their
// network homes (§7.9.6). Until it is set, no agent is connected.
func (e *Env) SetUnmount(fn vms.Unmounter) {
	e.unmountMu.Lock()
	defer e.unmountMu.Unlock()
	e.unmount = fn
}

// unmounter is the Service's Unmounter, which calls SetUnmount's.
func (e *Env) unmounter(ctx context.Context, id string, req vms.UnmountRequest) (string, error) {
	e.unmountMu.Lock()
	fn := e.unmount
	e.unmountMu.Unlock()
	if fn == nil {
		return "", vms.ErrNoAgent
	}
	return fn(ctx, id, req)
}

// errNoAgent is a sync push without a SyncPush.
var errNoAgent = errors.New("vmstest: no agent to push the home")

// ObjectStorage points the Env's config at a fake object store.
func (e *Env) ObjectStorage(c objstore.Config, prefix string) {
	e.Config.Storage.ObjectStorage = config.ObjectStorage{Endpoint: c.Endpoint, Bucket: c.Bucket, Region: c.Region, Prefix: prefix,
		AccessKeyID: config.Secret(c.AccessKeyID), SecretAccessKey: config.Secret(c.SecretAccessKey)}
}

// check fails the test on an error.
func check(tb testing.TB, err error) {
	tb.Helper()
	if err != nil {
		tb.Fatal(err)
	}
}

// New returns an Env whose provider, fake, is p, or the Env's Fake when p
// is nil.
func New(tb testing.TB, p providers.Provider) *Env {
	tb.Helper()
	e := &Env{T: tb, Store: storetest.New(tb), Clock: clock.NewFake(Start), Fake: &providertest.Fake{Name: "fake"}}
	if p == nil {
		p = e.Fake
	}
	if f, ok := p.(*providertest.Fake); ok {
		e.Fake = f
	}
	cfg, err := config.LoadWith("", func(string) (string, bool) { return "", false })
	check(tb, err)
	cfg.Server.PublicURL = "https://tidepool.example.com"
	// Tests make as many servers as they need; quotas' own tests set
	// the limits they check.
	cfg.Quotas.ConcurrentVMs.Limit = config.Unlimited
	cfg.Providers = config.Providers{{Name: "fake", Type: config.ProviderTypeScript, Script: config.ProviderScript{Path: "/fake.sh"}}}
	e.Config = cfg
	conf := func() *config.Config { return e.Config }
	e.Recorder = audit.New(audit.Options{Store: e.Store, Clock: e.Clock})
	hub := events.New(events.Options{Clock: e.Clock})
	tb.Cleanup(hub.Close)
	e.Feed = activity.New(activity.Options{Store: e.Store, Hub: hub, Clock: e.Clock})
	feed := e.Feed
	e.Queue = jobs.New(e.Store, jobs.Options{Clock: e.Clock})
	e.Providers = providers.New(providers.Options{Store: e.Store, Recorder: e.Recorder, Config: conf, Clock: e.Clock,
		Needed: vms.NeedingProvider,
		New:    func(config.Provider) (providers.Provider, error) { return p, nil }})
	e.Templates = templates.New(templates.Options{Store: e.Store, Recorder: e.Recorder, Config: conf, Clock: e.Clock})
	e.PKI, err = pki.Load(tb.Context(), pki.Options{Source: pkitest.Keys(tb), Store: e.Store, Clock: e.Clock})
	check(tb, err)
	e.Enroll = enroll.New(enroll.Options{Store: e.Store, Recorder: e.Recorder, PKI: e.PKI, Clock: e.Clock})
	e.Logs = &logtest.Buffer{}
	logger := slog.New(slog.NewTextHandler(e.Logs, nil))
	e.HomeCreds = homecreds.New(homecreds.Options{Store: e.Store, Recorder: e.Recorder, Key: make([]byte, providers.EnvKeySize),
		Clock: e.Clock, Logger: logger})
	e.Quotas = quotas.New(quotas.Options{Store: e.Store, Recorder: e.Recorder, Feed: feed, Config: conf, Clock: e.Clock, Logger: logger})
	e.Homes = homefiles.New(homefiles.Options{Store: e.Store, Recorder: e.Recorder, Clock: e.Clock})
	e.Secrets = secretstores.New(secretstores.Options{Store: e.Store, Recorder: e.Recorder, Config: conf, Clock: e.Clock})
	homeApply := func(ctx context.Context, id string, prev *homeseed.Preview) (homeseed.Result, error) {
		if e.HomeApply == nil {
			return homeseed.Result{}, errors.New("vmstest: no tunnel")
		}
		return e.HomeApply(ctx, id, prev)
	}
	e.Dotfiles = dotfiles.New(dotfiles.Options{Store: e.Store, Recorder: e.Recorder, Clock: e.Clock})
	dotfilesRun := func(ctx context.Context, id string, run int64) (vms.AgentAnswer, error) {
		if e.DotfilesRun == nil {
			return vms.AgentAnswer{State: vms.DotfilesIdle}, errors.New("vmstest: no tunnel")
		}
		return e.DotfilesRun(ctx, id, run)
	}
	secretsRefresh := func(ctx context.Context, id string, run int64) (vms.AgentAnswer, error) {
		if e.SecretsRefresh == nil {
			return vms.AgentAnswer{State: vms.DotfilesIdle}, errors.New("vmstest: no tunnel")
		}
		return e.SecretsRefresh(ctx, id, run)
	}
	tr := &http.Transport{}
	tb.Cleanup(tr.CloseIdleConnections)
	e.ObjectStorageHTTP = &http.Client{Transport: tr}
	e.Service, err = vms.New(tb.Context(), vms.Options{Store: e.Store, Recorder: e.Recorder, Feed: feed, Queue: e.Queue,
		Providers: e.Providers, Templates: e.Templates, Enroll: e.Enroll, Quotas: e.Quotas, Config: conf, SSHCAKey: e.PKI.SSHCAPublicKey,
		Homes: e.Homes, Secrets: e.Secrets, HomeApply: homeApply, Dotfiles: e.Dotfiles, DotfilesRun: dotfilesRun,
		SecretsRefresh: secretsRefresh, Clock: e.Clock, Logger: logger, Unmount: e.unmounter, HomeCredentials: e.HomeCreds.Values, SyncPush: func(ctx context.Context, id string) error {
			if e.SyncPush == nil {
				return errNoAgent
			}
			return e.SyncPush(ctx, id)
		}, ObjectStorageHTTP: e.ObjectStorageHTTP})
	check(tb, err)
	for i, u := range []struct{ id, name, role string }{{Ada, "ada", "admin"}, {Bob, "bob", "developer"}} {
		_, err := e.Store.DB().Exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
			VALUES (?, ?, ?, 'builtin', 0, ?, ?, ?)`, u.id, u.name, u.role, 10000+i, 10000+i, Start)
		check(tb, err)
	}
	e.Ctx = audit.WithActor(tb.Context(), audit.Actor{Kind: audit.KindUser, ID: Ada, Name: "ada"})
	e.Template = e.CreateTemplate("go-dev",
		`{"provider": "fake", "image": "tidepool-go", "size": "small", "regions": ["local", "remote"], "agent_install": "cloud_init"}`)
	return e
}

// KnownWithoutVolumes records that the fake provider answered
// volume-create unsupported before, as a test that makes many servers
// without running their jobs wants: a provider never asked has each
// create's volumes counted against the storage quota. New doesn't, so
// tests cover the cold start.
func (e *Env) KnownWithoutVolumes() {
	e.T.Helper()
	if _, err := e.Store.DB().Exec(`INSERT INTO provider_volume_modes (provider, mode, supported, learned_at)
		VALUES ('fake', 'volume-create', 0, ?)`, e.Clock.Now().UTC()); err != nil {
		e.T.Fatal(err)
	}
}

// CreateTemplate creates a database template from a JSON spec.
func (e *Env) CreateTemplate(name, spec string) templates.Template {
	e.T.Helper()
	sp, err := config.ParseTemplateSpec([]byte(spec))
	check(e.T, err)
	tpl, err := e.Templates.Create(e.Ctx, Ada, name, sp)
	check(e.T, err)
	return tpl
}

// Bootstrap has the server's agent ask for its plan and report its
// bootstrap succeeded, as a real agent does once its steps ran. The
// agent is the one AgentSerial names.
func (e *Env) Bootstrap(id string) error {
	p, err := e.Service.Plan(context.Background(), id, e.AgentSerial(id))
	if err != nil {
		return err
	}
	return e.Service.Bootstrapped(context.Background(), id, vms.Result{Run: p.Run, OK: true})
}

// AgentSerial is the certificate serial of the server's agent: it joins
// with the join token of the server's last create on the Fake when that
// token is unused, and is otherwise the server's newest live
// certificate, or "" when there is none.
func (e *Env) AgentSerial(id string) string {
	if token := e.createToken(id); token != "" {
		if en, err := e.Enroll.Join(context.Background(), token, newCSR(e.T)); err == nil {
			return en.Cert.Serial
		}
	}
	var serial string
	_ = e.Store.DB().QueryRow(`SELECT serial FROM agent_certs WHERE agent_kind = 'vm' AND agent_id = ? AND revoked_at IS NULL
		ORDER BY issued_at DESC, rowid DESC LIMIT 1`, id).Scan(&serial)
	return serial
}

// createToken is the join token in the user-data of the server's last
// create on the Fake, or "".
func (e *Env) createToken(id string) string {
	if e.Fake == nil {
		return ""
	}
	var data string
	for _, c := range e.Fake.Calls() {
		if c.Mode == providers.ModeCreate && c.VM != nil && c.VM.ID == id {
			data = c.UserData
		}
	}
	i := strings.Index(data, "tpj_")
	if i < 0 {
		return ""
	}
	data = data[i:]
	if j := strings.IndexAny(data, "\\\"' \n"); j >= 0 {
		data = data[:j]
	}
	return data
}

// newCSR is a certificate request for a new key.
func newCSR(t testing.TB) *x509.CertificateRequest {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	check(t, err)
	csr, err := x509.ParseCertificateRequest(der)
	check(t, err)
	return csr
}

// Run runs the job's next attempt with its handler and returns its
// error.
func (e *Env) Run(job jobs.Job) error {
	e.T.Helper()
	failed, err := e.attempt(job.ID)
	check(e.T, err)
	return failed
}

// RunOK runs the job's next attempt and fails the test on an error.
func (e *Env) RunOK(job jobs.Job) {
	e.T.Helper()
	check(e.T, e.Run(job))
}

// RunAll runs every pending job, oldest first, once.
func (e *Env) RunAll() {
	e.T.Helper()
	check(e.T, e.Drain())
}

// Drain runs every pending job, oldest first, once, returning the first
// error. Unlike RunAll it may be called from any goroutine.
func (e *Env) Drain() error {
	rows, err := e.Store.ReadDB().Query(`SELECT id FROM jobs WHERE state = 'pending' ORDER BY created_at, rowid`)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		_ = rows.Scan(&id)
		ids = append(ids, id)
	}
	_ = rows.Close()
	for _, id := range ids {
		failed, err := e.attempt(id)
		if _, held := jobs.IsHold(failed); held && err == nil {
			// Held jobs wait for their provider, as in the queue.
			continue
		}
		if err = errors.Join(failed, err); err != nil {
			return err
		}
	}
	return nil
}

// attempt runs the job's next attempt, returning the handler's error,
// and marks it succeeded when the handler succeeds, as the queue would,
// so it is no longer active. err is a failure to read or mark the job.
func (e *Env) attempt(id string) (failed, err error) {
	j, err := e.Queue.Get(context.Background(), id)
	if err != nil {
		return nil, err
	}
	j.Attempts++
	if failed := e.Service.RunJob(context.Background(), j); failed != nil {
		// A hold leaves the job pending, as the queue does, marked with
		// the provider it waits for.
		if name, held := jobs.IsHold(failed); held {
			_, err = e.Store.DB().Exec(`UPDATE jobs SET held_by = ? WHERE id = ?`, strings.ToLower(name), j.ID)
		}
		return fmt.Errorf("%s: %w", j.Kind, failed), err
	}
	_, err = e.Store.DB().Exec(`UPDATE jobs SET state = 'succeeded' WHERE id = ? AND state IN ('pending', 'running')`, j.ID)
	return nil, err
}
