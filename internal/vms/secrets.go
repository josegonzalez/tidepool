package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/secrets"
)

// Secrets (§7.19). A server's plan names the secret stores and the refs
// its agent fetches: the refs of the template version it was made from
// and then its owner's own. The control server never fetches a value
// and never holds one; it only says where the secrets are, and issues
// the agent an identity token for a store the server uses (§7.19.3).

// StepSecrets fetches the server's secrets, after the account exists
// and its home is in place, before a new home is seeded.
const StepSecrets = "secrets"

// namesSecrets reports whether what a bootstrap step says can name the
// owner's or the template's secrets and their stores: the secrets step, and
// the home_seed step, for a home file that holds a secret (§7.9.2.1).
func namesSecrets(step string) bool { return step == StepSecrets || step == StepHomeSeed }

// SecretSource is where stores and users' refs come from
// (internal/secretstores).
type SecretSource interface {
	// UserRefs lists a user's own refs.
	UserRefs(ctx context.Context, userID string) ([]secrets.Ref, error)
	// Effective returns the store a name means, the configuration
	// file's before the database's.
	Effective(ctx context.Context, name string) (secrets.Store, bool, error)
}

// SecretFetch is one secret the agent fetches: a ref with its path's
// variables filled in.
type SecretFetch struct {
	secrets.Ref
	// User is set for the owner's own ref. One that can't be fetched is
	// skipped and listed, where a template's fails the step.
	User bool
	// Available is false when the ref's store doesn't exist, or is one
	// users' refs may not name.
	Available bool
}

// SecretsPlan is what the secrets step fetches.
type SecretsPlan struct {
	// Stores are the stores the available refs name.
	Stores []secrets.Store
	// Refs are the template's refs and then the owner's, each with a
	// variable or a file to go to. The owner's wins over a template's
	// for the same one, unless it is skipped.
	Refs []SecretFetch
}

// serverSecrets are a server's refs, the template version's and the
// owner's, and the stores they may use, by name in lower case.
type serverSecrets struct {
	template, user []SecretFetch
	stores         map[string]secrets.Store
}

// store returns the plan's list of the stores the refs use.
func (ss serverSecrets) storesOf(refs []SecretFetch) []secrets.Store {
	var out []secrets.Store
	seen := map[string]bool{}
	for _, r := range refs {
		k := strings.ToLower(r.Store)
		if st, ok := ss.stores[k]; ok && r.Available && !seen[k] {
			seen[k] = true
			out = append(out, st)
		}
	}
	return out
}

// serverSecrets reads the refs of a server owned by ownerID whose
// template version has the settings.
func (s *Service) serverSecrets(ctx context.Context, ownerID string, set config.TemplateSettings, vars secrets.Vars) (serverSecrets, error) {
	out := serverSecrets{stores: map[string]secrets.Store{}}
	if s.secrets == nil {
		return out, nil
	}
	own, err := s.secrets.UserRefs(ctx, ownerID)
	if err != nil {
		return out, err
	}
	add := func(refs []secrets.Ref, user bool) ([]SecretFetch, error) {
		var list []SecretFetch
		for _, r := range refs {
			st, ok, err := s.secrets.Effective(ctx, r.Store)
			if err != nil {
				return nil, err
			}
			// A store that stopped taking users' refs stops serving them.
			ok = ok && (!user || st.UserRefs)
			if ok {
				out.stores[strings.ToLower(r.Store)] = st
			}
			r.Path = secrets.RenderPath(r.Path, vars)
			list = append(list, SecretFetch{Ref: r, User: user, Available: ok})
		}
		return list, nil
	}
	if out.template, err = add(set.SecretRefs, false); err != nil {
		return out, err
	}
	out.user, err = add(own, true)
	return out, err
}

// secretsPlan is the plan's secrets: the refs with a variable or a
// file, the template's and then the owner's. Both are sent when they
// set the same variable or file: the agent uses the owner's and falls
// back to the template's when the owner's is skipped, so a user's ref
// that can't be fetched never takes the template's value away. Nil when
// there are none.
func (ss serverSecrets) plan() *SecretsPlan {
	var refs []SecretFetch
	for _, r := range ss.template {
		if r.Env != "" || r.File != "" {
			refs = append(refs, r)
		}
	}
	for _, r := range ss.user {
		if r.Env != "" || r.File != "" {
			refs = append(refs, r)
		}
	}
	if len(refs) == 0 {
		return nil
	}
	return &SecretsPlan{Stores: ss.storesOf(refs), Refs: refs}
}

// SecretStoreAudience returns the audience of the named secret store
// for the server's identity tokens (§7.19.3), and false when there is
// no such store, the server doesn't use it (no ref of its template
// version or of its owner names it) or it has a stored credential,
// whose servers get sessions instead (§7.19.4). They read the same, so
// an agent can't learn which stores exist.
func (s *Service) SecretStoreAudience(ctx context.Context, id, name string) (string, bool, error) {
	st, ok, err := s.SecretStoreFor(ctx, id, name)
	if !ok || err != nil || st.StoredCredential {
		return "", false, err
	}
	return st.Audience, true, nil
}

// SecretStoreFor returns the named secret store when the server uses
// it, and false when there is no such store or the server doesn't use
// it, as SecretStoreAudience reads them.
func (s *Service) SecretStoreFor(ctx context.Context, id, name string) (secrets.Store, bool, error) {
	var ownerID, tplID string
	var tplVersion int
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT coalesce(owner_id, ''), template_id, template_version FROM vms
		WHERE id = ? AND state NOT IN (?, ?)`, id, StateTerminating, StateTerminated).Scan(&ownerID, &tplID, &tplVersion)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && ownerID == "") {
		return secrets.Store{}, false, nil
	}
	if err != nil {
		return secrets.Store{}, false, fmt.Errorf("vms: reading %s: %w", id, err)
	}
	ver, err := s.tpls.Version(ctx, tplID, tplVersion)
	if err != nil {
		return secrets.Store{}, false, fmt.Errorf("vms: reading the template of %s: %w", id, err)
	}
	ss, err := s.serverSecrets(ctx, ownerID, ver.Settings, secrets.Vars{})
	if err != nil {
		return secrets.Store{}, false, err
	}
	for _, r := range append(ss.template, ss.user...) {
		if st, ok := ss.stores[strings.ToLower(r.Store)]; ok && r.Available && strings.EqualFold(r.Store, name) {
			return st, true, nil
		}
	}
	return secrets.Store{}, false, nil
}
