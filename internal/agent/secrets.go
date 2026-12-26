package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"slices"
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
	chown, err := s.sys.LookPath("chown")
	if err != nil {
		return fmt.Errorf("chown isn't installed: %w", err)
	}
	// A new file gets the variables, the group and the mode before it
	// takes the old one's place, so a session that starts meanwhile, or
	// after a failure, reads the old ones whole.
	tmp := file + ".new"
	defer func() { _ = s.sys.Remove(tmp) }()
	if err := s.sys.WriteFile(tmp, directsession.EncodeSecretEnv(vars), 0o400); err != nil {
		return err
	}
	out := newTail(maxStepOutput)
	if err := s.sys.Run(ctx, out, chown, "0:"+strconv.Itoa(a.Gid), tmp); err != nil {
		return &outputError{err: fmt.Errorf("chown failed: %w", err), output: out.String()}
	}
	if err := s.sys.Chmod(tmp, 0o440); err != nil {
		return err
	}
	return s.sys.Rename(tmp, file)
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
	// kept is one of the owner's refs that a refresh couldn't fetch:
	// value is its variable's, as it is, and its file stays as it is.
	kept bool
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
	return s.fetchSecrets(ctx, p, false)
}

// fetchSecrets is the secrets step, or, with refresh, a refresh of a
// running server's secrets, in which one of the owner's refs that can't
// be fetched keeps the value it last gave its variable or file, listed
// as skipped, so a store that doesn't answer takes nothing from
// sessions that worked. One Tidepool no longer allows is dropped. A
// refresh that wrote the new values and couldn't remove the files of refs
// no longer set returns its detail with the error.
func (s steps) fetchSecrets(ctx context.Context, p gen.AgentBootstrap, refresh bool) (string, error) {
	a := p.Account
	if !loginRE.MatchString(a.Login) || a.Uid <= 0 || a.Gid <= 0 {
		return "", fmt.Errorf("the account %q has no login, uid and gid to fetch secrets for", a.Login)
	}
	if p.Secrets == nil {
		// Nothing to fetch, so nothing is kept from an earlier run.
		s.owner.remember(a, s.owner.secretValues(a))
		if err := s.writeSecretEnv(ctx, a, nil); err != nil {
			return "", fmt.Errorf("removing the secret variables: %w", err)
		}
		pruned := s.owner.pruneSecretFiles(ctx, p, nil)
		return "the server has no secret refs" + pruned.text(), pruned.failed(refresh)
	}
	ss := s.fetcher.sessions(p.Secrets.Stores)
	var fetched, skipped []string
	skip := func(r gen.AgentSecretRef, err error) {
		skipped = append(skipped, secretName(r.Source)+": "+err.Error())
	}
	// The owner's refs first: those fetched take their variable or file.
	var mine []fetchedSecret
	taken := map[string]bool{}
	// dropped are the refs a refresh takes for gone from the plan.
	var dropped []int
	for i, r := range p.Secrets.Refs {
		if !r.Source.User {
			continue
		}
		f, err := ss.fetch(ctx, r)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if err != nil {
			skip(r, err)
			if refresh && notAllowed(err) {
				dropped = append(dropped, i)
				continue
			}
			var ok bool
			if f, ok = s.keptSecret(a, r); !refresh || !ok {
				continue
			}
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
			if !f.kept {
				skip(f.ref, errEnvFull)
			}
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
	var files []fetchedSecret
	for _, f := range use {
		switch {
		case f.ref.Env != nil:
			vars[*f.ref.Env] = string(f.value)
		case f.ref.File != nil && !f.kept:
			files = append(files, f)
		}
		if !f.kept {
			fetched = append(fetched, secretName(f.ref.Source))
		}
	}
	// What the variables and files hold, and held until now, is masked
	// in what the owner's commands print (§7.20.1).
	seen := s.owner.secretValues(a)
	for _, f := range use {
		seen = append(seen, string(f.value))
	}
	s.owner.remember(a, seen)
	// The files first. The owner's processes can make writing them fail
	// each time, which must not keep a secret that was changed or taken
	// away on the server: the variables, which only root writes, and the
	// removal of files go on after it, in a time of their own when the
	// writer used up the step's.
	holding := map[string][]byte{}
	res, werr := s.writeSecretFiles(ctx, a, files, holding)
	if werr != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return "", werr
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), afterWriteTimeout)
		defer cancel()
	}
	var mineEnv, theirEnv []string
	for _, f := range use {
		switch {
		case f.ref.Env == nil:
		case f.ref.Source.User:
			mineEnv = append(mineEnv, secretTarget(f.ref))
		default:
			theirEnv = append(theirEnv, secretTarget(f.ref))
		}
	}
	// What the template takes is off the owner's record before it is
	// written, and what the owner's refs set on it after, so a value of
	// the template's is never kept for the owner's.
	if err := s.owner.noteMine(a, nil, theirEnv); err != nil {
		return "", fmt.Errorf("recording the secret variables: %w", err)
	}
	if err := s.writeSecretEnv(ctx, a, vars); err != nil {
		return "", fmt.Errorf("writing the secret variables: %w", err)
	}
	if err := s.owner.noteMine(a, mineEnv, nil); err != nil {
		return "", fmt.Errorf("recording the secret variables: %w", err)
	}
	// Only now that the new values are in place are the files of refs
	// the plan no longer has removed (§7.19.2), and then those a file
	// among them stood in the way of written.
	left := *p.Secrets
	left.Refs = nil
	for i, r := range p.Secrets.Refs {
		if !slices.Contains(dropped, i) {
			left.Refs = append(left.Refs, r)
		}
	}
	p.Secrets = &left
	if errors.Is(werr, errStays) {
		// The remover would be held up as the writer is.
		return secretsSummary(fetched, skipped, len(vars), res, prunedFiles{}), filesFailed(werr)
	}
	pruned := s.owner.pruneSecretFiles(ctx, p, holding)
	if werr != nil {
		return secretsSummary(fetched, skipped, len(vars), res, pruned), errors.Join(filesFailed(werr), pruned.failed(refresh))
	}
	if again := unblocked(files, res.skipped, pruned.removed); len(again) > 0 {
		more, err := s.writeSecretFiles(ctx, a, again, holding)
		if err != nil {
			return "", err
		}
		res.written += more.written
		res.replaced = append(res.replaced, more.replaced...)
		res.skipped = slices.DeleteFunc(res.skipped, func(k homeseed.Skip) bool {
			return slices.ContainsFunc(again, func(f fetchedSecret) bool { return *f.ref.File == k.Path })
		})
		res.skipped = append(res.skipped, more.skipped...)
	}
	return secretsSummary(fetched, skipped, len(vars), res, pruned), pruned.failed(refresh)
}

// afterWriteTimeout bounds what a secrets step still does once writing its
// files failed.
const afterWriteTimeout = 10 * time.Second

// filesFailed is a step whose variables were set, and whose files
// couldn't all be written.
func filesFailed(err error) error {
	return fmt.Errorf("the secret variables were set, but the files weren't all written: %w", err)
}

// failed is why a refresh that couldn't remove the files of refs no longer
// set failed, as they may hold a secret that was taken away. A start goes
// on, its detail naming them: they are no reason to keep the server down.
func (p prunedFiles) failed(refresh bool) error {
	if p.err == nil || !refresh {
		return nil
	}
	return fmt.Errorf("the secrets were refreshed, but the files of refs no longer set couldn't be removed: %w", p.err)
}

// secretsSummary is the step's detail: which secrets were fetched and
// which of the owner's were skipped, by name and store, never a value.
func secretsSummary(fetched, skipped []string, vars int, res secretFilesResult, pruned prunedFiles) string {
	sort.Strings(fetched)
	var b strings.Builder
	fmt.Fprintf(&b, "fetched %d secrets: %d environment variables, %d files written", len(fetched), vars, res.written)
	if len(fetched) > 0 {
		b.WriteString("\n" + strings.Join(fetched, ", "))
	}
	for _, s := range skipped {
		b.WriteString("\nskipped " + s)
	}
	if len(res.replaced) > 0 {
		b.WriteString("\nreplaced " + strings.Join(res.replaced, ", "))
	}
	for _, s := range res.skipped {
		fmt.Fprintf(&b, "\nnot written %s: %s", s.Path, s.Reason)
	}
	b.WriteString(pruned.text())
	return b.String()
}

// text is the lines the step's detail says of the files removed and
// left, "" for none.
func (p prunedFiles) text() string {
	var b strings.Builder
	if n := len(p.removed); n > 0 {
		fmt.Fprintf(&b, "\nremoved %d secret files of refs no longer set", n)
	}
	for _, n := range p.notes {
		b.WriteString("\n" + n)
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

// notAllowed reports whether a ref failed because Tidepool gives it no
// store, as one that was deleted or takes no users' refs any more,
// rather than because the store or the way to it failed.
func notAllowed(err error) bool {
	ae, ok := errors.AsType[*APIError](err)
	return errors.Is(err, errUnavailable) || ok && ae.Code == "unknown_store"
}

// keptSecret is what one of the owner's refs set the last time, and
// whether one of theirs was the last to set it, rather than the
// template's: its variable's value, or its file, which the record has.
func (s steps) keptSecret(a gen.AgentAccount, r gen.AgentSecretRef) (fetchedSecret, bool) {
	out := fetchedSecret{ref: r, kept: true}
	if !s.owner.setLast(a, secretTarget(r)) {
		return out, false
	}
	if r.File != nil {
		return out, s.owner.wrote(a, *r.File)
	}
	for _, kv := range s.owner.secretVars(a.Uid) {
		if v, ok := strings.CutPrefix(kv, *r.Env+"="); ok {
			out.value = []byte(v)
			return out, true
		}
	}
	return out, false
}

// userTargets are the targets of the plan's refs of the owner's own.
func userTargets(p *gen.AgentSecrets) map[string]bool {
	out := map[string]bool{}
	if p == nil {
		return out
	}
	for _, r := range p.Refs {
		if r.Source.User {
			out[secretTarget(r)] = true
		}
	}
	return out
}

// plannedFiles are the files the plan's refs set, by their paths in the
// home, whether or not they are fetched.
func plannedFiles(p *gen.AgentSecrets) map[string]bool {
	out := map[string]bool{}
	if p == nil {
		return out
	}
	for _, r := range p.Refs {
		if r.File != nil {
			out[path.Clean(*r.File)] = true
		}
	}
	return out
}
