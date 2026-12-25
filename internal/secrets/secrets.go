// Package secrets holds what secret stores and secret refs are on both
// sides (PRD §7.19): their fields and rules, which the configuration and
// the control server check, and the small clients the agent fetches
// values with, presenting Tidepool's identity token to Vault, AWS
// Secrets Manager, GCP Secret Manager or Azure Key Vault. The control
// server calls a store only to log in with a stored credential
// (credential.go) and never sees a value. It imports only homeseed's
// path and mode rules.
package secrets

import (
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/homeseed"
)

// Store types.
const (
	TypeVault = "vault"
	TypeAWS   = "aws"
	TypeGCP   = "gcp"
	TypeAzure = "azure"
)

// Types lists the store types.
var Types = []string{TypeVault, TypeAWS, TypeGCP, TypeAzure}

// Limits on stores and refs.
const (
	// MaxRefs is the most secret refs a template version or a user has.
	MaxRefs = 50
	// MaxValueBytes is the largest value a ref may fetch.
	MaxValueBytes = 64 << 10
	// MaxPathBytes is the longest path in a store, and MaxKeyBytes the
	// longest key of a value's field.
	MaxPathBytes = 1024
	MaxKeyBytes  = 255
	// MaxAudience is the longest audience, as the issuer's.
	MaxAudience = 256
	// DefaultFileMode is a file target's mode when it names none.
	DefaultFileMode = "0600"
	// DefaultVaultMount is where Vault's JWT auth method is mounted when
	// a store names no mount.
	DefaultVaultMount = "jwt"
)

// Store is a secret store (§7.19.2): where a backend is and how
// Tidepool's identity tokens log in to it. It holds no credential.
type Store struct {
	// Name is what refs give as their store: 1-64 letters, digits and
	// . _ -, starting with a letter or digit, unique without regard to
	// case.
	Name string `yaml:"name" json:"name"`
	// Type is one of Types.
	Type string `yaml:"type" json:"type"`
	// Audience is the aud of the identity tokens issued for the store
	// (§7.19.3), such as sts.amazonaws.com.
	Audience string `yaml:"audience" json:"audience"`
	// Address is a Vault server's URL, or an Azure key vault's.
	Address string `yaml:"address" json:"address"`
	// Role is what the tokens are accepted under: a Vault JWT role, an
	// AWS role's ARN, the GCP service account to act as (optional), or
	// an Azure application's client id.
	Role string `yaml:"role" json:"role"`
	// Region is the AWS region.
	Region string `yaml:"region" json:"region"`
	// Mount is where Vault's JWT auth method is mounted; jwt when empty.
	Mount string `yaml:"mount" json:"mount"`
	// Namespace is a Vault namespace.
	Namespace string `yaml:"namespace" json:"namespace"`
	// Tenant is the Azure tenant.
	Tenant string `yaml:"tenant" json:"tenant"`
	// UserRefs lets users point their own refs at the store; only
	// templates may otherwise.
	UserRefs bool `yaml:"user_refs" json:"user_refs"`
	// StoredCredential is set for a store Tidepool holds a credential
	// for (§7.19.4): the control server logs in with it and hands the
	// agent a short-lived session in place of an identity token. Only a
	// database store can have one, so it is never read from the
	// configuration file, and the credential itself is never in a Store.
	StoredCredential bool `yaml:"-" json:"-"`
}

// Ref is a secret ref (§7.19.2): a path in a store and where its value
// goes on a server, an environment variable or a file in the owner's
// home. A ref with neither is for a home file that names it (§7.9.2.1).
type Ref struct {
	// Name is the ref's, unique among its owner's.
	Name string `yaml:"name" json:"name"`
	// Store names the secret store.
	Store string `yaml:"store" json:"store"`
	// Path is the secret's path in the store. It may use the variables
	// PathVars lists.
	Path string `yaml:"path" json:"path"`
	// Key is the field of the secret to take, when the secret is a JSON
	// object or a Vault key-value secret; empty for the whole value.
	Key string `yaml:"key" json:"key"`
	// Env is the environment variable the value is set as.
	Env string `yaml:"env" json:"env"`
	// File is the file the value is written to, relative to the home,
	// with Mode, octal, DefaultFileMode when empty.
	File string `yaml:"file" json:"file"`
	Mode string `yaml:"mode" json:"mode"`
}

// Problem is what's wrong with a store, or with one ref of a list, or,
// with Index -1, with the list.
type Problem struct {
	Index int
	Field string
	Msg   string
}

var (
	storeNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	refNameRE   = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	envNameRE   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	mountRE     = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}(/[A-Za-z0-9_.-]{1,64}){0,7}$`)
	regionRE    = regexp.MustCompile(`^[a-z]{2}(-[a-z]+){1,3}-[0-9]{1,2}$`)
	roleARNRE   = regexp.MustCompile(`^arn:aws[a-z-]{0,16}:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$`)
	gcpAccount  = regexp.MustCompile(`^[a-z0-9-]{1,64}@[a-z0-9.-]{1,128}\.gserviceaccount\.com$`)
	azureIDRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,127}$`)
)

// ValidStoreName reports whether s can be a store's name.
func ValidStoreName(s string) bool { return storeNameRE.MatchString(s) }

// plain reports whether s is 1 to limit bytes of printable UTF-8.
func plain(s string, limit int) bool {
	return s != "" && len(s) <= limit && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || r == utf8.RuneError
	})
}

// checkURL reports why s isn't a store's address: an http or https URL
// (https only unless plainHTTP) with a host and nothing after its path.
func checkURL(s string, plainHTTP bool) string {
	u, err := url.Parse(s)
	switch {
	case err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !plain(s, 512):
		return "must be a URL with a host, without a user, query or fragment"
	case u.Scheme == "https" || (plainHTTP && u.Scheme == "http"):
		return ""
	case plainHTTP:
		return "must be an http or https URL"
	}
	return "must be an https URL"
}

// CheckStore lists what's wrong with a store: its name, type and
// audience, and the fields its type needs or doesn't take.
func CheckStore(s Store) []Problem {
	var out []Problem
	add := func(field, msg string, args ...any) {
		out = append(out, Problem{Field: field, Msg: fmt.Sprintf(msg, args...)})
	}
	if !ValidStoreName(s.Name) {
		add("name", "must be 1-64 letters, digits and . _ -, starting with a letter or digit")
	}
	// A store with a stored credential needs no audience, since no
	// identity token is issued for it; one it keeps is still checked,
	// for when the credential is removed.
	if (!s.StoredCredential || s.Audience != "") && !plain(s.Audience, MaxAudience) {
		add("audience", "must be 1-%d printable characters", MaxAudience)
	}
	// A stored credential's session reads what the credential may,
	// whoever the server's user is, except an AWS role assumed with the
	// user's session tags (§7.19.4).
	if s.StoredCredential && s.UserRefs && (s.Type != TypeAWS || s.Role == "") {
		add("user_refs", "can't be on for a store with a stored credential, whose access can't be limited to each user, unless it is an aws store with a role")
	}
	// unused refuses a field the type doesn't take, so a store isn't
	// saved with a setting that does nothing.
	unused := func(fields map[string]string) {
		for _, f := range slices.Sorted(maps.Keys(fields)) {
			if fields[f] != "" {
				add(f, "isn't a setting of %s stores", s.Type)
			}
		}
	}
	switch s.Type {
	case TypeVault:
		// The control server sends a stored credential to the address,
		// so it must be https; identity tokens may go over http, warned.
		if msg := checkURL(s.Address, !s.StoredCredential); msg != "" {
			if s.StoredCredential && strings.HasPrefix(s.Address, "http://") {
				msg += ", since the control server sends the stored credential to it"
			}
			add("address", "%s", msg)
		}
		// A store with a stored credential logs in with its AppRole, so
		// the JWT role is optional, kept for when the credential is
		// removed.
		if (!s.StoredCredential || s.Role != "") && (!plain(s.Role, 128) || strings.ContainsAny(s.Role, " /")) {
			add("role", "must be the JWT role's name, 1-128 characters without spaces or slashes")
		}
		if s.Mount != "" && !mountRE.MatchString(s.Mount) {
			add("mount", "must be the auth method's mount path, such as jwt or approle")
		}
		if s.Namespace != "" && !mountRE.MatchString(s.Namespace) {
			add("namespace", "must be a namespace path, such as team/dev")
		}
		unused(map[string]string{"region": s.Region, "tenant": s.Tenant})
	case TypeAWS:
		switch {
		case s.StoredCredential && s.Role == "":
			// The credential's own access, through GetSessionToken.
		case !roleARNRE.MatchString(s.Role):
			add("role", "must be an IAM role's ARN, such as arn:aws:iam::123456789012:role/tidepool")
		case strings.HasPrefix(s.Role, "arn:aws-cn:"):
			add("role", "is in the China partition, which isn't supported")
		}
		switch {
		case !regionRE.MatchString(s.Region):
			add("region", "must be an AWS region, such as us-east-1")
		case strings.HasPrefix(s.Region, "cn-"):
			add("region", "is in the China partition, which isn't supported")
		}
		unused(map[string]string{"address": s.Address, "mount": s.Mount, "namespace": s.Namespace, "tenant": s.Tenant})
	case TypeGCP:
		if (!s.StoredCredential || s.Audience != "") && !strings.HasPrefix(s.Audience, "//iam.googleapis.com/") {
			add("audience", "must be the workload identity pool provider's resource name, starting with //iam.googleapis.com/")
		}
		if s.Role != "" && !gcpAccount.MatchString(s.Role) {
			add("role", "must be empty or the email of the service account to act as")
		}
		// Acting as a service account gives every server that
		// account's access, whatever the token's claims say, so such
		// a store is no store for users' own either (§7.19.3).
		if s.UserRefs && s.Role != "" {
			add("user_refs", "can't be on for gcp stores with a role, whose service account's access can't be limited to each user")
		}
		unused(map[string]string{"address": s.Address, "region": s.Region, "mount": s.Mount, "namespace": s.Namespace, "tenant": s.Tenant})
	case TypeAzure:
		if msg := checkURL(s.Address, false); msg != "" {
			add("address", "%s", msg)
		}
		if !azureIDRE.MatchString(s.Role) {
			add("role", "must be the application's client id")
		}
		if !azureIDRE.MatchString(s.Tenant) {
			add("tenant", "must be the tenant's id or domain")
		}
		// An Azure application's access can't be narrowed by a token's
		// claims, so every server the store accepts reads the same
		// secrets: no store for users' own (§7.19.3).
		if s.UserRefs {
			add("user_refs", "can't be on for azure stores, whose access can't be limited to each user")
		}
		unused(map[string]string{"region": s.Region, "mount": s.Mount, "namespace": s.Namespace})
	default:
		add("type", "must be one of %s", strings.Join(Types, ", "))
	}
	return out
}

// StoreWarnings lists what an admin should know about a store that
// doesn't stop it from being saved.
func StoreWarnings(s Store) []string {
	if s.Type == TypeVault && strings.HasPrefix(strings.ToLower(s.Address), "http://") {
		return []string{"The address is http, so identity tokens, the store's tokens and secrets cross the network unencrypted. Use https outside a test."}
	}
	return nil
}

// reservedEnv are variables a session's own setup decides, which a
// secret can't replace.
var reservedEnv = []string{"HOME", "USER", "LOGNAME", "SHELL", "PATH", "MAIL", "TERM", "TMPDIR", "PWD", "SSH_AUTH_SOCK",
	"SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "SSH_ORIGINAL_COMMAND"}

// EnvProblem reports why a ref can't set the variable, or "": the name
// must be valid, not one a session's setup or Tidepool sets, and not one
// dangerous reports, which a shell, loader or tool reads as code or as a
// place to load code from.
func EnvProblem(name string, dangerous func(string) bool) string {
	u := strings.ToUpper(name)
	switch {
	case !envNameRE.MatchString(name):
		return "must be 1-128 letters, digits and _, not starting with a digit"
	case slices.Contains(reservedEnv, u) || strings.HasPrefix(u, "TIDEPOOL_"):
		return fmt.Sprintf("%q is set for every session and can't be a secret", name)
	case dangerous != nil && dangerous(name):
		return fmt.Sprintf("%q can make a shell or a tool run other code, so a secret can't set it", name)
	}
	return ""
}

// CheckRefs lists what's wrong with a list of refs: each ref's fields, a
// name, variable or file listed twice, and more than MaxRefs. dangerous
// reports the variables no ref may set (config.DangerousEnv).
func CheckRefs(refs []Ref, dangerous func(string) bool) []Problem {
	var out []Problem
	if len(refs) > MaxRefs {
		out = append(out, Problem{Index: -1, Msg: fmt.Sprintf("must have at most %d secret refs", MaxRefs)})
	}
	names, envs, files := map[string]bool{}, map[string]bool{}, map[string]bool{}
	twice := func(seen map[string]bool, i int, field, v string) {
		if v != "" && seen[v] {
			out = append(out, Problem{Index: i, Field: field, Msg: fmt.Sprintf("%q is listed twice", v)})
		}
		seen[v] = true
	}
	for i, r := range refs {
		for _, p := range CheckRef(r, dangerous) {
			p.Index = i
			out = append(out, p)
		}
		twice(names, i, "name", r.Name)
		twice(envs, i, "env", r.Env)
		twice(files, i, "file", r.File)
	}
	return out
}

// CheckRef lists what's wrong with one ref, with Index 0.
func CheckRef(r Ref, dangerous func(string) bool) []Problem {
	var out []Problem
	add := func(field, msg string) { out = append(out, Problem{Field: field, Msg: msg}) }
	if !refNameRE.MatchString(r.Name) {
		add("name", "must be 1-64 lowercase letters, digits, _ and -, starting with a letter")
	}
	if !ValidStoreName(r.Store) {
		add("store", "must name a secret store")
	}
	if !plain(r.Path, MaxPathBytes) {
		add("path", fmt.Sprintf("must be 1-%d bytes of text without control characters", MaxPathBytes))
	} else if !cleanPath(r.Path) {
		add("path", "can't have an empty part or a . or .. part, so it can't start or end with a slash")
	}
	if r.Key != "" && !plain(r.Key, MaxKeyBytes) {
		add("key", fmt.Sprintf("must be at most %d bytes of text without control characters", MaxKeyBytes))
	}
	if r.Env != "" && r.File != "" {
		add("file", "can't be set with env; a ref goes to one place")
	}
	if r.Env != "" {
		if msg := EnvProblem(r.Env, dangerous); msg != "" {
			add("env", msg)
		}
	}
	if r.File != "" {
		if err := homeseed.CheckPath(r.File); err != nil {
			add("file", err.Error())
		}
	}
	if r.Mode != "" && r.File == "" {
		add("mode", "applies only to a ref with a file")
	} else if _, err := homeseed.ParseMode(r.Mode); err != nil {
		add("mode", err.Error())
	}
	return out
}

// cleanPath reports whether no part of a path in a store is empty, "."
// or "..", so a path names the same secret however a store's server
// reads it.
func cleanPath(p string) bool {
	for part := range strings.SplitSeq(p, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// FileMode is the mode of a ref's file, DefaultFileMode when it names
// none.
func (r Ref) FileMode() string {
	if r.Mode == "" {
		return DefaultFileMode
	}
	return r.Mode
}

// Vars are the values a ref's path may use; see RenderPath.
type Vars struct {
	Username     string
	ServerName   string
	ServerID     string
	TemplateName string
}

// pathVarRE is a variable in a ref's path.
var pathVarRE = regexp.MustCompile(`\{\{\s*(user\.username|server\.name|server\.id|template\.name)\s*\}\}`)

// RenderPath fills the variables in a ref's path: {{user.username}},
// {{server.name}}, {{server.id}} and {{template.name}}, so one template
// ref reaches a path of each user's own. A server's name is its owner's
// choice, so it tells servers apart but is no boundary between users;
// its id is Tidepool's. Anything else in braces is left as it is.
func RenderPath(p string, v Vars) string {
	values := map[string]string{"user.username": v.Username, "server.name": v.ServerName, "server.id": v.ServerID,
		"template.name": v.TemplateName}
	return pathVarRE.ReplaceAllStringFunc(p, func(m string) string {
		return values[pathVarRE.FindStringSubmatch(m)[1]]
	})
}

// StoreNames are the names of the stores the refs name, in lower case.
func StoreNames(refs []Ref) map[string]bool {
	out := map[string]bool{}
	for _, r := range refs {
		out[strings.ToLower(r.Store)] = true
	}
	return out
}

// Find returns the ref with the name.
func Find(refs []Ref, name string) (Ref, bool) {
	i := slices.IndexFunc(refs, func(r Ref) bool { return r.Name == name })
	if i < 0 {
		return Ref{}, false
	}
	return refs[i], true
}
