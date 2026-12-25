package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/directsession"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/secrets"
)

// Secrets (§7.19): the agent fetches its server's secrets straight from
// their stores, so the control server never holds one. For each store
// it asks the control server for an identity token (§7.19.3), presents
// it to the store and reads the secrets the plan's refs name; for a
// store with a stored credential it asks instead for the session the
// control server's login with it gave (§7.19.4), never the credential,
// and reads the secrets with that. A value
// goes to the owner's sessions as an environment variable, through a
// file only root may change that Tidepool's login shell reads, or into
// a file in the owner's home, written as the owner. Tokens, store
// sessions and values are held in memory for the step only, and no
// error, log line or report carries a value: a store's answers are
// never quoted (secrets.Error).

// storeTimeout bounds one request to a secret store.
const storeTimeout = 30 * time.Second

// secretFetcher fetches secrets with the agent's identity tokens.
type secretFetcher struct {
	// token gets an identity token for the named store from the control
	// server.
	token func(ctx context.Context, store string) (string, error)
	// session gets the session of the control server's login to a
	// store with a stored credential (§7.19.4), in place of a token.
	session func(ctx context.Context, store string) (secrets.StoreSession, error)
	// client logs in to stores.
	client *secrets.Fetcher
	// userTimeout bounds the fetch of one of the owner's own refs;
	// userFetchTimeout when zero.
	userTimeout time.Duration
}

// identityToken asks the control server for an identity token for the
// store, with the identity the agent's tunnel opened with.
func (a *Agent) identityToken(ctx context.Context, store string) (string, error) {
	id := a.seedID.Load()
	if id == nil {
		return "", errors.New("the agent has no identity yet")
	}
	var out gen.AgentIdentityToken
	if err := a.post(ctx, "/agent/identity-token", &id.Cert, gen.AgentIdentityTokenRequest{Store: store}, &out); err != nil {
		return "", err
	}
	return out.Token, nil
}

// storeSession asks the control server for a session of a store with a
// stored credential, which the control server logs in to on the agent's
// behalf, so the agent never holds the credential (§7.19.4).
func (a *Agent) storeSession(ctx context.Context, store string) (secrets.StoreSession, error) {
	id := a.seedID.Load()
	if id == nil {
		return secrets.StoreSession{}, errors.New("the agent has no identity yet")
	}
	var out gen.AgentStoreSession
	if err := a.post(ctx, "/agent/store-session", &id.Cert, gen.AgentIdentityTokenRequest{Store: store}, &out); err != nil {
		return secrets.StoreSession{}, err
	}
	str := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	return secrets.StoreSession{Kind: string(out.Kind), Token: str(out.Token), AccessKeyID: str(out.AccessKeyId),
		SecretAccessKey: str(out.SecretAccessKey), SessionToken: str(out.SessionToken), ExpiresAt: out.ExpiresAt}, nil
}

// storeSessions are the stores of one step, each logged in to once, the
// first time one of its secrets is fetched.
type storeSessions struct {
	f      *secretFetcher
	stores map[string]secrets.Store
	open   map[string]secrets.Session
	failed map[string]error
	// slow are the stores that didn't answer one of the owner's refs
	// in time; their later ones are skipped at once.
	slow map[string]bool
}

// sessions starts a step's sessions for the stores a plan or a seed
// names.
func (f *secretFetcher) sessions(stores []gen.AgentSecretStore) *storeSessions {
	ss := &storeSessions{f: f, stores: map[string]secrets.Store{}, open: map[string]secrets.Session{}, failed: map[string]error{},
		slow: map[string]bool{}}
	str := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	for _, st := range stores {
		ss.stores[strings.ToLower(st.Name)] = secrets.Store{Name: st.Name, Type: st.Type, Audience: st.Audience,
			Address: str(st.Address), Role: str(st.Role), Region: str(st.Region), Mount: str(st.Mount),
			Namespace: str(st.Namespace), Tenant: str(st.Tenant), StoredCredential: st.Credential != nil && *st.Credential}
	}
	return ss
}

// open gets a session of a store with a stored credential from the
// control server.
func (f *secretFetcher) open(ctx context.Context, st secrets.Store) (secrets.Session, error) {
	if f.session == nil {
		return nil, errors.New("the agent can't get store sessions")
	}
	s, err := f.session(ctx, st.Name)
	if err != nil {
		return nil, fmt.Errorf("getting a session from the control server: %w", err)
	}
	return f.client.Open(st, s)
}

// errUnavailable is a ref whose store the plan doesn't give it.
var errUnavailable = errors.New("the secret store doesn't exist or isn't one this secret ref may use")

// get fetches the secret a source names. Its errors name the store and
// what failed, never a value.
func (ss *storeSessions) get(ctx context.Context, src gen.AgentSecretSource) ([]byte, error) {
	if ss == nil || ss.f == nil {
		return nil, errors.New("the agent can't fetch secrets")
	}
	key := strings.ToLower(src.Store)
	st, ok := ss.stores[key]
	if !src.Available || !ok {
		return nil, errUnavailable
	}
	if err := ss.failed[key]; err != nil {
		return nil, err
	}
	sess := ss.open[key]
	if sess == nil {
		var err error
		if st.StoredCredential {
			sess, err = ss.f.open(ctx, st)
		} else {
			var token string
			if token, err = ss.f.token(ctx, st.Name); err == nil {
				sess, err = ss.f.client.Login(ctx, st, token)
			} else {
				err = fmt.Errorf("getting an identity token: %w", err)
			}
		}
		if err != nil {
			// A store that refuses the login refuses it for every ref;
			// one that ran out of time may answer the next.
			if ctx.Err() == nil {
				ss.failed[key] = err
			}
			return nil, err
		}
		ss.open[key] = sess
	}
	value, err := sess.Get(ctx, src.Path)
	if err != nil {
		return nil, err
	}
	k := ""
	if src.Key != nil {
		k = *src.Key
	}
	return secrets.Pick(value, k)
}

// secretName says which secret an error or a summary is about.
func secretName(src gen.AgentSecretSource) string {
	return fmt.Sprintf("%s (store %s)", src.Name, src.Store)
}

// secretEnvFile is where the account's secret variables are kept.
func secretEnvFile(uid int) string {
	return directsession.SecretEnvFile(directsession.SecretEnvDir, uid)
}

// clearSecretEnv removes every account's secret variables: a run
// without a secrets step is of a server with none.
func (s steps) clearSecretEnv() {
	entries, err := s.sys.ReadDir(directsession.SecretEnvDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		_ = s.sys.Remove(directsession.SecretEnvDir + "/" + e.Name())
	}
}

// writeSecretEnv replaces the account's secret variables: a file in a
// folder only root may write, owned by root and readable by the
// account's own group, which is the account's alone (the control server
// assigns each user a gid of their own, and the account step makes the
// group). An account without variables has no file.
func (s steps) writeSecretEnv(ctx context.Context, a gen.AgentAccount, vars map[string]string) error {
	file := secretEnvFile(a.Uid)
	if len(vars) == 0 {
		return s.sys.Remove(file)
	}
	if err := rootFolder(ctx, s.sys, s.rootUID, directsession.SecretEnvDir); err != nil {
		return err
	}
	// Nobody but root reads the file until it is the account's group's.
	if err := s.sys.WriteFile(file, directsession.EncodeSecretEnv(vars), 0o400); err != nil {
		return err
	}
	chown, err := s.sys.LookPath("chown")
	if err != nil {
		return fmt.Errorf("chown isn't installed: %w", err)
	}
	out := newTail(maxStepOutput)
	if err := s.sys.Run(ctx, out, chown, "0:"+strconv.Itoa(a.Gid), file); err != nil {
		return &outputError{err: fmt.Errorf("chown failed: %w", err), output: out.String()}
	}
	return s.sys.Chmod(file, 0o440)
}

// userFetchTimeout bounds the fetch of one of the owner's own refs, so
// a store of theirs that doesn't answer is skipped rather than using up
// the step's time and failing it.
const userFetchTimeout = 20 * time.Second

// errSlowStore skips the owner's later refs of a store that didn't
// answer one of them in time.
var errSlowStore = errors.New("the store didn't answer in time")

// fetchedSecret is a ref's value, checked for where it goes.
type fetchedSecret struct {
	ref   gen.AgentSecretRef
	value []byte
	mode  fs.FileMode
}

// target names the variable or the file a ref sets.
func secretTarget(r gen.AgentSecretRef) string {
	if r.Env != nil {
		return "env:" + *r.Env
	}
	if r.File != nil {
		return "file:" + *r.File
	}
	return ""
}

// envSize is what a variable takes of directsession.MaxSecretEnv.
func (f fetchedSecret) envSize() int {
	if f.ref.Env == nil {
		return 0
	}
	return len(*f.ref.Env) + len(f.value) + 2
}

// value fetches the secret a source names. One of the owner's own gets
// userFetchTimeout, and a store that doesn't answer it in time is
// skipped for the owner's later ones.
func (ss *storeSessions) value(ctx context.Context, src gen.AgentSecretSource) ([]byte, error) {
	if !src.User || ss == nil {
		return ss.get(ctx, src)
	}
	key := strings.ToLower(src.Store)
	if ss.slow[key] {
		return nil, errSlowStore
	}
	timeout := userFetchTimeout
	if ss.f != nil && ss.f.userTimeout > 0 {
		timeout = ss.f.userTimeout
	}
	sub, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	value, err := ss.get(sub, src)
	if err != nil && sub.Err() != nil && ctx.Err() == nil {
		ss.slow[key] = true
		return nil, errSlowStore
	}
	return value, err
}

// fetch gets a ref's value and checks it fits where it goes.
func (ss *storeSessions) fetch(ctx context.Context, r gen.AgentSecretRef) (fetchedSecret, error) {
	out := fetchedSecret{ref: r}
	value, err := ss.value(ctx, r.Source)
	if err != nil {
		return out, err
	}
	out.value = value
	switch {
	case r.Env != nil:
		if bytes.IndexByte(value, 0) >= 0 {
			return out, errors.New("the value holds a NUL byte, so it can't be an environment variable")
		}
		if out.envSize() > directsession.MaxSecretEnv {
			return out, errEnvFull
		}
	case r.File != nil:
		mode := secrets.DefaultFileMode
		if r.Mode != nil {
			mode = *r.Mode
		}
		if out.mode, err = homeseed.ParseMode(mode); err != nil {
			return out, err
		}
		if err := homeseed.CheckPath(*r.File); err != nil {
			return out, err
		}
	}
	return out, nil
}

// errEnvFull refuses a variable past directsession.MaxSecretEnv.
var errEnvFull = fmt.Errorf("the server's secret variables would take over %d KiB in all", directsession.MaxSecretEnv>>10)

// secrets is the secrets step: it fetches the plan's refs, sets the
// variables and writes the files. The owner's own ref wins over the
// template's for the same variable or file. A template's ref that
// can't be fetched fails the step, unless the owner's value stands in
// for it; the owner's own is skipped and listed, and the template's
// value for the same variable or file, when there is one, stays, so
// a mistake in one of the owner's neither keeps their servers from
// starting nor takes the template's value away.
func (s steps) secrets(ctx context.Context, p gen.AgentBootstrap) (string, error) {
	a := p.Account
	if !loginRE.MatchString(a.Login) || a.Uid <= 0 || a.Gid <= 0 {
		return "", fmt.Errorf("the account %q has no login, uid and gid to fetch secrets for", a.Login)
	}
	if p.Secrets == nil {
		// Nothing to fetch, so nothing is kept from an earlier run.
		if err := s.writeSecretEnv(ctx, a, nil); err != nil {
			return "", fmt.Errorf("removing the secret variables: %w", err)
		}
		s.owner.setSecretFiles(a, nil)
		return "the server has no secret refs", nil
	}
	ss := s.fetcher.sessions(p.Secrets.Stores)
	var fetched, skipped []string
	skip := func(r gen.AgentSecretRef, err error) {
		skipped = append(skipped, secretName(r.Source)+": "+err.Error())
	}
	// The owner's refs first: those fetched take their variable or file.
	var mine []fetchedSecret
	taken := map[string]bool{}
	for _, r := range p.Secrets.Refs {
		if !r.Source.User {
			continue
		}
		f, err := ss.fetch(ctx, r)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if err != nil {
			skip(r, err)
			continue
		}
		mine = append(mine, f)
		taken[secretTarget(r)] = true
	}
	// Then every one of the template's, counted against the variables'
	// limit before any of the owner's, so that the owner's refs can
	// neither crowd a template's out nor fail the step. One that can't
	// be fetched is let through only while the owner's value stands in
	// for it.
	var use []fetchedSecret
	at := map[string]int{}
	failed := map[string]error{}
	size := 0
	for _, r := range p.Secrets.Refs {
		if r.Source.User {
			continue
		}
		f, err := ss.fetch(ctx, r)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if err == nil && size+f.envSize() > directsession.MaxSecretEnv {
			err = errEnvFull
		}
		if err != nil {
			err = fmt.Errorf("the secret %s: %w", secretName(r.Source), err)
			if !taken[secretTarget(r)] || errors.Is(err, errEnvFull) {
				return "", err
			}
			failed[secretTarget(r)] = err
			continue
		}
		size += f.envSize()
		at[secretTarget(r)] = len(use)
		use = append(use, f)
	}
	// The owner's go in while they fit: one takes the place of the
	// template's value only when it fits in the room that leaves.
	for _, f := range mine {
		target := secretTarget(f.ref)
		i, replaces := at[target]
		next := size + f.envSize()
		if replaces {
			next -= use[i].envSize()
		}
		switch {
		case next > directsession.MaxSecretEnv:
			if err := failed[target]; err != nil {
				// Nothing is left for the variable: the template's
				// ref failed, as it would have without the owner's.
				return "", err
			}
			skip(f.ref, errEnvFull)
			continue
		case replaces:
			use[i] = f
		default:
			at[target] = len(use)
			use = append(use, f)
		}
		size = next
	}
	vars := map[string]string{}
	var files bytes.Buffer
	st := homeseed.NewStream(&files)
	nfiles := 0
	// What the files hold is masked in what the owner's commands print
	// (§7.20.1), as the variables' values are.
	held := map[string][]byte{}
	defer func() { s.owner.setSecretFiles(a, held) }()
	for _, f := range use {
		switch {
		case f.ref.Env != nil:
			vars[*f.ref.Env] = string(f.value)
		case f.ref.File != nil:
			if err := st.File(*f.ref.File, f.mode, f.value); err != nil {
				return "", fmt.Errorf("the secret %s: %w", secretName(f.ref.Source), err)
			}
			held[*f.ref.File] = f.value
			nfiles++
		}
		fetched = append(fetched, secretName(f.ref.Source))
	}
	if err := st.Close(); err != nil {
		return "", err
	}
	if err := s.writeSecretEnv(ctx, a, vars); err != nil {
		return "", fmt.Errorf("writing the secret variables: %w", err)
	}
	var res homeseed.Result
	if nfiles > 0 {
		if s.seeder == nil || s.seeder.write == nil {
			return "", errors.New("the agent can't write files into the home")
		}
		var err error
		if res, err = s.seeder.write(ctx, a, "/home/"+a.Login, false, nil, io.Reader(&files)); err != nil {
			return "", fmt.Errorf("writing the secret files: %w", err)
		}
	}
	return secretsSummary(fetched, skipped, len(vars), res), nil
}

// secretsSummary is the step's detail: which secrets were fetched and
// which of the owner's were skipped, by name and store, never a value.
func secretsSummary(fetched, skipped []string, vars int, res homeseed.Result) string {
	sort.Strings(fetched)
	var b strings.Builder
	fmt.Fprintf(&b, "fetched %d secrets: %d environment variables, %d files written", len(fetched), vars, res.WrittenCount+res.OverwrittenCount)
	if len(fetched) > 0 {
		b.WriteString("\n" + strings.Join(fetched, ", "))
	}
	for _, s := range skipped {
		b.WriteString("\nskipped " + s)
	}
	for _, s := range res.Skipped {
		fmt.Fprintf(&b, "\nnot written %s: %s", s.Path, s.Reason)
	}
	return b.String()
}

// newSecretFetcher is the agent's fetcher: tokens from the control
// server, and stores reached directly.
func (a *Agent) newSecretFetcher(client *http.Client) *secretFetcher {
	if client == nil {
		client = secrets.NewHTTPClient(storeTimeout)
	}
	return &secretFetcher{token: a.identityToken, session: a.storeSession, client: &secrets.Fetcher{HTTP: client, Now: a.clock.Now}}
}
