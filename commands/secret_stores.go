package commands

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// The secret stores commands (PRD §7.19.1) and the user's secret refs
// (§7.19.2). No command takes a secret's value: servers fetch them from
// the stores themselves. A store's stored credential (§7.19.4) is read
// from a file, so it stays out of the shell's history and the process
// list, and is never printed.

// storeArgument is a secret store named by its name or id.
var storeArgument = command.Argument{Name: "store", Description: "the secret store's name or id", Type: command.ArgumentString}

// resolveStore returns the store named by arg, an id or a name; a name
// finds the store in use, so a declared one before a database one it
// hides.
func (c *apiCommand) resolveStore(arg string) (gen.SecretStore, error) {
	var list gen.SecretStoreList
	if err := c.call(http.MethodGet, "/api/admin/secret-stores", nil, &list); err != nil {
		return gen.SecretStore{}, err
	}
	for _, s := range list.Items {
		if s.Id == arg {
			return s, nil
		}
	}
	for _, s := range list.Items {
		if strings.EqualFold(s.Name, arg) && !s.HiddenByConfig {
			return s, nil
		}
	}
	return gen.SecretStore{}, command.NewUserError(fmt.Sprintf("no secret store %q", arg), "List secret stores with `tidepool secret-stores list`.")
}

// storeFlags are the flags create and edit share.
type storeFlags struct {
	audience, address, role, region, mount, namespace, tenant string
	userRefs                                                  bool
	// credentialFile holds a stored credential as JSON, or - for stdin.
	credentialFile string
	flags          *flag.FlagSet
}

func (s *storeFlags) add(f *flag.FlagSet) {
	f.StringVar(&s.audience, "audience", "", "the identity tokens' audience, which the store checks")
	f.StringVar(&s.address, "address", "", "a vault store's server URL, or an azure store's key vault URL")
	f.StringVar(&s.role, "role", "", "a vault JWT role, an aws IAM role's ARN, a gcp service account or an azure client id")
	f.StringVar(&s.region, "region", "", "an aws store's region")
	f.StringVar(&s.mount, "mount", "", "where a vault store's JWT auth method is mounted (default jwt)")
	f.StringVar(&s.namespace, "namespace", "", "a vault store's namespace")
	f.StringVar(&s.tenant, "tenant", "", "an azure store's tenant id or domain")
	f.BoolVar(&s.userRefs, "user-refs", false, "let users point their own secret refs at the store")
	f.StringVar(&s.credentialFile, "credential-file", "",
		"a JSON file holding the store's stored credential (role_id and secret_id, access_key_id and secret_access_key, key, or client_secret), or - for stdin")
	s.flags = f
}

// SecretStoresListCommand lists secret stores.
type SecretStoresListCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *SecretStoresListCommand) Name() string { return "secret-stores list" }

// Synopsis returns a one-line description of the command.
func (c *SecretStoresListCommand) Synopsis() string { return "List secret stores (admins)" }

// Help returns the command's help text.
func (c *SecretStoresListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *SecretStoresListCommand) Examples() []command.Example {
	return []command.Example{{Description: "List the secret stores", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments: none.
func (c *SecretStoresListCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *SecretStoresListCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// storeSource is a store's source as the commands print it.
func storeSource(s gen.SecretStore) string {
	if s.HiddenByConfig {
		return string(s.Source) + " (hidden by config)"
	}
	return string(s.Source)
}

// Run runs the command.
func (c *SecretStoresListCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		var list gen.SecretStoreList
		if err := c.call(http.MethodGet, "/api/admin/secret-stores", nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Items)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, s := range list.Items {
			users := "no"
			if s.UserRefs {
				users = "yes"
			}
			login := "identity token"
			if s.CredentialSet {
				login = "stored credential"
			}
			rows = append(rows, []string{s.Id, s.Name, string(s.Type), storeSource(s), users, login, s.Audience})
		}
		return c.OutputTable([]string{"ID", "Name", "Type", "Source", "User refs", "Login", "Audience"}, rows)
	})
}

// SecretStoresShowCommand shows a secret store.
type SecretStoresShowCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *SecretStoresShowCommand) Name() string { return "secret-stores show" }

// Synopsis returns a one-line description of the command.
func (c *SecretStoresShowCommand) Synopsis() string { return "Show a secret store (admins)" }

// Help returns the command's help text.
func (c *SecretStoresShowCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *SecretStoresShowCommand) Examples() []command.Example {
	return []command.Example{{Description: "Show the vault store", Command: fmt.Sprintf("%s %s vault", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *SecretStoresShowCommand) Arguments() []command.Argument {
	return []command.Argument{storeArgument}
}

// FlagSet returns the command's flags.
func (c *SecretStoresShowCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *SecretStoresShowCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		s, err := c.resolveStore(arguments["store"].StringValue())
		if err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(s)
		}
		lines := []string{"ID:         " + s.Id, "Name:       " + s.Name, "Type:       " + string(s.Type), "Source:     " + storeSource(s),
			"Audience:   " + visible.Line(s.Audience)}
		for _, f := range [][2]string{{"Address:    ", s.Address}, {"Role:       ", s.Role}, {"Region:     ", s.Region},
			{"Mount:      ", s.Mount}, {"Namespace:  ", s.Namespace}, {"Tenant:     ", s.Tenant}} {
			if f[1] != "" {
				lines = append(lines, f[0]+visible.Line(f[1]))
			}
		}
		lines = append(lines, fmt.Sprintf("User refs:  %t", s.UserRefs))
		if s.CredentialSet {
			set := "Credential: stored"
			if s.CredentialSetAt != nil {
				set += ", set " + s.CredentialSetAt.UTC().Format("2006-01-02 15:04 UTC")
			}
			if s.CredentialSetBy != nil {
				set += " by " + *s.CredentialSetBy
			}
			lines = append(lines, set)
		}
		c.Ui.Output(printable(strings.Join(lines, "\n")))
		return nil
	})
}

// SecretStoresCreateCommand creates a database secret store.
type SecretStoresCreateCommand struct {
	apiCommand
	storeFlags
	typ string
}

// Name returns the command's name.
func (c *SecretStoresCreateCommand) Name() string { return "secret-stores create" }

// Synopsis returns a one-line description of the command.
func (c *SecretStoresCreateCommand) Synopsis() string { return "Create a secret store (admins)" }

// Help returns the command's help text.
func (c *SecretStoresCreateCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *SecretStoresCreateCommand) Examples() []command.Example {
	app := c.AppName()
	return []command.Example{
		{Description: "Add a Vault server whose JWT role tidepool takes the servers' tokens",
			Command: fmt.Sprintf("%s %s vault --type vault --address https://vault.example.com --role tidepool --audience vault", app, c.Name())},
		{Description: "Add AWS Secrets Manager, read through an IAM role",
			Command: fmt.Sprintf("%s %s aws --type aws --region us-east-1 --role arn:aws:iam::123456789012:role/tidepool --audience sts.amazonaws.com", app, c.Name())},
		{Description: "Add a Vault server that can't trust Tidepool's issuer, with an AppRole Tidepool logs in with",
			Command: fmt.Sprintf("%s %s legacy --type vault --address https://vault.example.com --credential-file approle.json", app, c.Name())},
	}
}

// maxCredentialFile bounds a stored credential's file.
const maxCredentialFile = 128 << 10

// readStoreCredential reads a stored credential's JSON from a file, or
// stdin for -.
func readStoreCredential(path string) (*gen.SecretStoreCredential, error) {
	r, err := command.OpenInput(path)
	if err != nil {
		return nil, command.NewUserError("can't read the credential: "+err.Error(), "")
	}
	defer func() { _ = r.Close() }()
	b, err := io.ReadAll(io.LimitReader(r, maxCredentialFile+1))
	if err != nil {
		return nil, command.NewUserError("can't read the credential: "+err.Error(), "")
	}
	if len(b) > maxCredentialFile {
		return nil, command.NewUserError(fmt.Sprintf("the credential file is over %d KiB", maxCredentialFile>>10), "")
	}
	var cred gen.SecretStoreCredential
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cred); err != nil {
		// The decoder's error can quote the file, which holds a secret.
		return nil, command.NewUserError("the credential file isn't a JSON object of a credential's fields",
			`Give {"role_id", "secret_id"} for vault, {"access_key_id", "secret_access_key"} for aws, {"key"} for gcp or {"client_secret"} for azure.`)
	}
	return &cred, nil
}

// Arguments returns the command's positional arguments.
func (c *SecretStoresCreateCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "name", Description: "the secret store's name", Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *SecretStoresCreateCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	c.add(f)
	f.StringVar(&c.typ, "type", "", "the store's type: vault, aws, gcp or azure")
	return f
}

// Run runs the command.
func (c *SecretStoresCreateCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		if c.typ == "" || (c.audience == "" && c.credentialFile == "") {
			return command.NewUsageError("pass --type, and --audience or --credential-file")
		}
		f := c.flags
		body := gen.SecretStoreCreate{Name: arguments["name"].StringValue(), Type: gen.SecretStoreType(c.typ),
			Audience: optional(f, "audience", c.audience),
			Address:  optional(f, "address", c.address), Role: optional(f, "role", c.role), Region: optional(f, "region", c.region),
			Mount: optional(f, "mount", c.mount), Namespace: optional(f, "namespace", c.namespace), Tenant: optional(f, "tenant", c.tenant)}
		if f.Changed("user-refs") {
			body.UserRefs = &c.userRefs
		}
		if c.credentialFile != "" {
			cred, err := readStoreCredential(c.credentialFile)
			if err != nil {
				return err
			}
			body.Credential = cred
		}
		var s gen.SecretStore
		if err := c.call(http.MethodPost, "/api/admin/secret-stores", body, &s); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(s)
		}
		c.Success(fmt.Sprintf("Created secret store %s (%s)", s.Name, s.Id))
		return nil
	})
}

// SecretStoresEditCommand changes a database secret store.
type SecretStoresEditCommand struct {
	apiCommand
	storeFlags
	removeCredential bool
}

// Name returns the command's name.
func (c *SecretStoresEditCommand) Name() string { return "secret-stores edit" }

// Synopsis returns a one-line description of the command.
func (c *SecretStoresEditCommand) Synopsis() string { return "Change a secret store (admins)" }

// Help returns the command's help text.
func (c *SecretStoresEditCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *SecretStoresEditCommand) Examples() []command.Example {
	app := c.AppName()
	return []command.Example{
		{Description: "Let users point their own secret refs at a store", Command: fmt.Sprintf("%s %s vault --user-refs", app, c.Name())},
		{Description: "Change a store's role", Command: fmt.Sprintf("%s %s vault --role tidepool-servers", app, c.Name())},
		{Description: "Replace a store's stored credential from stdin",
			Command: fmt.Sprintf("%s %s legacy --credential-file - < approle.json", app, c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *SecretStoresEditCommand) Arguments() []command.Argument {
	return []command.Argument{storeArgument}
}

// FlagSet returns the command's flags.
func (c *SecretStoresEditCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	c.add(f)
	f.BoolVar(&c.removeCredential, "federate", false, "remove the store's stored credential, so its servers present identity tokens again")
	return f
}

// Run runs the command.
func (c *SecretStoresEditCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		f := c.flags
		body := gen.SecretStoreUpdate{Audience: optional(f, "audience", c.audience), Address: optional(f, "address", c.address),
			Role: optional(f, "role", c.role), Region: optional(f, "region", c.region), Mount: optional(f, "mount", c.mount),
			Namespace: optional(f, "namespace", c.namespace), Tenant: optional(f, "tenant", c.tenant)}
		if f.Changed("user-refs") {
			body.UserRefs = &c.userRefs
		}
		if c.credentialFile != "" && c.removeCredential {
			return command.NewUsageError("pass --credential-file or --federate, not both")
		}
		if c.credentialFile != "" {
			cred, err := readStoreCredential(c.credentialFile)
			if err != nil {
				return err
			}
			body.Credential = cred
		}
		if c.removeCredential {
			body.RemoveCredential = &c.removeCredential
		}
		if body.Credential == nil && body.RemoveCredential == nil && body.Audience == nil && body.Address == nil && body.Role == nil &&
			body.Region == nil && body.Mount == nil && body.Namespace == nil && body.Tenant == nil && body.UserRefs == nil {
			return command.NewUsageError("pass a setting to change, such as --role, --user-refs or --credential-file")
		}
		s, err := c.resolveStore(arguments["store"].StringValue())
		if err != nil {
			return err
		}
		var out gen.SecretStore
		if err := c.call(http.MethodPatch, "/api/admin/secret-stores/"+url.PathEscape(s.Id), body, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		c.Success("Saved secret store " + out.Name)
		return nil
	})
}

// SecretStoresDeleteCommand deletes a database secret store.
type SecretStoresDeleteCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *SecretStoresDeleteCommand) Name() string { return "secret-stores delete" }

// Synopsis returns a one-line description of the command.
func (c *SecretStoresDeleteCommand) Synopsis() string {
	return "Delete a secret store no secret ref names (admins)"
}

// Help returns the command's help text.
func (c *SecretStoresDeleteCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *SecretStoresDeleteCommand) Examples() []command.Example {
	return []command.Example{{Description: "Delete a secret store", Command: fmt.Sprintf("%s %s vault", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *SecretStoresDeleteCommand) Arguments() []command.Argument {
	return []command.Argument{storeArgument}
}

// FlagSet returns the command's flags.
func (c *SecretStoresDeleteCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *SecretStoresDeleteCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		s, err := c.resolveStore(arguments["store"].StringValue())
		if err != nil {
			return err
		}
		if err := c.call(http.MethodDelete, "/api/admin/secret-stores/"+url.PathEscape(s.Id), nil, nil); err != nil {
			return err
		}
		c.Success("Deleted secret store " + s.Name)
		return nil
	})
}

// SecretsListCommand lists the user's own secret refs.
type SecretsListCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *SecretsListCommand) Name() string { return "secrets list" }

// Synopsis returns a one-line description of the command.
func (c *SecretsListCommand) Synopsis() string {
	return "List your secret refs, which say where your servers fetch secrets from"
}

// Help returns the command's help text.
func (c *SecretsListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *SecretsListCommand) Examples() []command.Example {
	return []command.Example{{Description: "List your secret refs", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments: none.
func (c *SecretsListCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *SecretsListCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *SecretsListCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		var list gen.SecretRefList
		if err := c.call(http.MethodGet, "/api/me/secret-refs", nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Items)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, r := range list.Items {
			target := "for home files"
			switch {
			case r.Env != "" && r.File != "":
				target = "$" + r.Env + ", ~/" + r.File
			case r.Env != "":
				target = "$" + r.Env
			case r.File != "":
				target = "~/" + r.File
			}
			rows = append(rows, []string{r.Name, r.Store, r.Path, r.Key, target})
		}
		return c.OutputTable([]string{"Name", "Store", "Path", "Key", "Given as"}, rows)
	})
}
