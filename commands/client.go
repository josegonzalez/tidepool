package commands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
)

// maxResponseBody caps what the client reads of a response.
const maxResponseBody = 16 << 20

// apiCommand is the base of the commands that call the control server's
// JSON API with an API token (PRD §7.26.3). The server's URL comes from
// --server or TIDEPOOL_SERVER, and the token from a file named by
// --token-file or TIDEPOOL_TOKEN_FILE, since a token on the command line
// or in the environment leaks into process listings and shell history.
// Without them, the server is the one last signed in to with `tidepool
// login`, and the token the one it saved for that server. The saved
// server is used only with its saved token, never with one from a file.
type apiCommand struct {
	command.Meta

	server    string
	tokenFile string
	// token is the token read from tokenFile or the saved ones, once.
	token string
	// anonymous sends no token.
	anonymous bool

	// httpClient replaces the command's HTTP client in tests.
	httpClient *http.Client
}

// OutputTable writes rows as command.Meta's does, with the cells cleaned
// for a terminal, since much of what a server lists was named by its users:
// without control characters, which could move the cursor or start a new
// line, or those that change the direction of text. With --json they stay
// as they are, for programs.
func (c *apiCommand) OutputTable(headers []string, rows [][]string) error {
	if c.IsJSON() {
		return c.Meta.OutputTable(headers, rows)
	}
	clean := make([][]string, len(rows))
	for i, row := range rows {
		clean[i] = make([]string, len(row))
		for j, cell := range row {
			clean[i][j] = cleanCell(cell)
		}
	}
	return c.Meta.OutputTable(headers, clean)
}

// cleanCell is shown without a limit, and with a space for each line end
// and tab, which part words.
func cleanCell(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, s)
	return auth.CleanText(s, len(s))
}

// flagSet returns the flags every API command takes, plus --json and,
// for lists, --plain.
func (c *apiCommand) flagSet(name string, list bool, extra ...command.FlagSetFlags) *flag.FlagSet {
	bits := command.FlagSetClient | command.FlagSetJSON
	for _, b := range extra {
		bits |= b
	}
	if list {
		bits |= command.FlagSetPlain
	}
	f := c.FlagSet(name, bits)
	f.StringVar(&c.server, "server", "", "the control server's URL, such as https://tidepool.example.com; the last one signed in to by default, needed with --token-file")
	c.EnvFlag(f, "server")
	f.StringVar(&c.tokenFile, "token-file", "", "file holding an API token, or - to read it from stdin; the one tidepool login saved by default")
	c.EnvFlag(f, "token-file")
	return f
}

// AutocompleteArgs completes no arguments.
func (c *apiCommand) AutocompleteArgs() complete.Predictor { return complete.PredictNothing }

// AutocompleteFlags completes the flags every API command takes.
func (c *apiCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(
		c.Meta.AutocompleteFlags(command.FlagSetClient|command.FlagSetJSON|command.FlagSetPlain),
		complete.Flags{"--server": complete.PredictAnything, "--token-file": complete.PredictFiles("*")},
	)
}

// call sends a request to the API and decodes a JSON response into out,
// when out is not nil. An error response becomes a UserError with the
// server's message.
func (c *apiCommand) call(method, path string, in, out any) error {
	return c.callContext(c.commandContext(), method, path, in, out)
}

// callContext is call bound to ctx rather than the command's context.
func (c *apiCommand) callContext(ctx context.Context, method, path string, in, out any) error {
	resp, err := c.send(ctx, method, path, in, "application/json")
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return unreadable(err)
	}
	if out == nil || len(data) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return command.NewUserError("the server's response isn't valid: "+err.Error(), "Check --server names a Tidepool server.")
	}
	return nil
}

// commandContext returns the command's context, which an interrupt
// cancels.
func (c *apiCommand) commandContext() context.Context {
	// A request with a fixed method and path can't fail.
	req, _ := c.NewRequest(http.MethodGet, "/", nil)
	return req.Context()
}

// eventStream is the media type of Server-Sent Events.
const eventStream = "text/event-stream"

// send sends a request to the API, accepting the media type accept, and
// returns a successful response for the caller to read and close. An
// error response becomes a UserError with the server's message. A
// stream (accept eventStream), an export bundle (bundleType) and a recording
// (castType) have no timeout but ctx's.
func (c *apiCommand) send(ctx context.Context, method, path string, in any, accept string) (*http.Response, error) {
	base, err := c.baseURL()
	if err != nil {
		return nil, err
	}
	token := ""
	if !c.anonymous {
		if token, err = c.readToken(); err != nil {
			return nil, err
		}
	}

	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return nil, command.Internal(err)
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, body)
	if err != nil {
		return nil, command.Internal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Accept", accept)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := c.httpClient
	if client == nil {
		client = c.HTTPClient()
	}
	// A redirect would carry the token elsewhere; report it instead.
	noRedirects := *client
	noRedirects.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	// A stream, an export bundle read from the archive and a long
	// recording take as long as they take.
	if accept == eventStream || accept == bundleType || accept == castType {
		noRedirects.Timeout = 0
	}
	resp, err := noRedirects.Do(req)
	if err != nil {
		ue := command.NewUserError("can't reach the server: "+err.Error(), "Check --server.")
		ue.Err = &netError{err: err}
		return nil, ue
	}
	if resp.StatusCode < 300 {
		return resp, nil
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 400 {
		return nil, command.NewUserError(fmt.Sprintf("the server answered %d %s, redirecting to %q, which the CLI doesn't follow",
			resp.StatusCode, http.StatusText(resp.StatusCode), resp.Header.Get("Location")),
			"Pass the URL the server should be reached at as --server.")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return nil, unreadable(err)
	}
	return nil, apiError(base, resp.StatusCode, data)
}

// baseURL returns --server, or the server last signed in to, without a
// trailing slash.
func (c *apiCommand) baseURL() (string, error) {
	if c.server == "" {
		if err := c.refuseEmpty("server", "no server given"); err != nil {
			return "", err
		}
		// The saved server goes with the saved token. A token of the
		// user's own is for a server only they know.
		if c.tokenFile != "" {
			return "", command.NewUserError("no server given: a token from --token-file or TIDEPOOL_TOKEN_FILE isn't sent to the saved server",
				"Name the token's server with --server or TIDEPOOL_SERVER, or leave the token out to use what `tidepool login` saved.")
		}
		creds, err := c.readCredentials()
		if err != nil {
			return "", err
		}
		c.server = creds.Default
	}
	if c.server == "" {
		return "", command.NewUserError("no server given", "Sign in with `tidepool login --server <url>`, pass --server with the control server's URL, or set TIDEPOOL_SERVER.")
	}
	u, err := url.Parse(c.server)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", command.NewUserError(fmt.Sprintf("%q isn't a server URL", c.server), "Pass a URL such as https://tidepool.example.com.")
	}
	if u.Scheme == "http" && !loopback(u.Hostname()) {
		return "", command.NewUserError(fmt.Sprintf("refusing to send an API token over plain HTTP to %s", u.Host),
			"Use an https:// URL; http:// is only for this machine (localhost, 127.0.0.1 or ::1).")
	}
	return strings.TrimRight(c.server, "/"), nil
}

// refuseEmpty returns an error when the flag, whose value is empty, was
// given anyway, on the command line or in the environment: a script's
// unset variable (`--server "$STAGING"`) must not mean the saved login.
func (c *apiCommand) refuseEmpty(name, problem string) error {
	switch source := c.ValueSource(name); source {
	case "default":
		return nil
	case "flag":
		return command.NewUserError(problem+": --"+name+" is empty", "Leave --"+name+" out to use what `tidepool login` saved.")
	default:
		source = strings.TrimPrefix(source, "env ")
		return command.NewUserError(fmt.Sprintf("%s: the %s from %s is empty", problem, name, source),
			fmt.Sprintf("Unset it in %s to use what `tidepool login` saved.", source))
	}
}

// loginAgain is the command that signs in to server, for hints. It names
// the server, since without it the command signs in to the default one.
func loginAgain(server string) string {
	return "`tidepool login --server " + serverKey(server) + "`"
}

// loopback reports whether host names this machine.
func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// readToken reads the API token from --token-file once per command, so
// a command that makes several requests reads stdin (`-`) only once. It
// warns when other users can read the file. Without --token-file it is
// the token `tidepool login` saved for the server the command calls, and
// never another server's.
func (c *apiCommand) readToken() (string, error) {
	if c.token != "" {
		return c.token, nil
	}
	if c.tokenFile == "" {
		if err := c.refuseEmpty("token-file", "no API token given"); err != nil {
			return "", err
		}
		base, err := c.baseURL()
		if err != nil {
			return "", err
		}
		creds, err := c.readCredentials()
		if err != nil {
			return "", err
		}
		saved, ok := creds.Servers[serverKey(base)]
		if !ok {
			return "", command.NewUserError("no API token for "+serverKey(base),
				"Sign in with "+loginAgain(base)+", pass --token-file with a file holding a token, or set TIDEPOOL_TOKEN_FILE.")
		}
		c.token = saved.Token
		return c.token, nil
	}
	if c.tokenFile != "-" {
		if info, err := os.Stat(c.tokenFile); err == nil && info.Mode().Perm()&0o077 != 0 {
			c.Ui.Warn(fmt.Sprintf("%s can be read by other users; restrict it with chmod 600", c.tokenFile))
		}
	}
	token, err := command.ReadSecret(c.tokenFile)
	if err != nil {
		return "", command.NewUserError("can't read the API token: "+err.Error(), "")
	}
	if token = strings.TrimSpace(token); token == "" {
		return "", command.NewUserError("the API token is empty", "Put the token in the file named by --token-file.")
	}
	c.token = token
	return token, nil
}

// apiError turns an error response of server's into a UserError.
func apiError(server string, status int, data []byte) error {
	var e gen.Error
	if err := json.Unmarshal(data, &e); err != nil || e.Error.Code == "" {
		ue := command.NewUserError(fmt.Sprintf("the server answered %d %s", status, http.StatusText(status)), "Check --server names a Tidepool server.")
		ue.Err = &apiStatus{Status: status}
		return ue
	}
	msg := e.Error.Message
	if e.Error.Details != nil {
		if problems, ok := (*e.Error.Details)["problems"].([]any); ok && len(problems) > 1 {
			for _, p := range problems {
				msg += fmt.Sprintf("\n  %v", p)
			}
		}
	}
	hint := ""
	switch {
	case status == http.StatusUnauthorized:
		hint = "The token may have expired or been revoked. Sign in again with " + loginAgain(server) + ", or check the token in --token-file."
	case e.Error.Code == "insufficient_scope":
		hint = "Use a token with a wider scope."
	case e.Error.Code == "session_required":
		hint = "Do this in the web UI."
	case e.Error.Code == "config_managed":
		hint = "Change it in the configuration file instead."
	case e.Error.Code == "quota_exceeded":
		hint = "See your quotas with `tidepool quotas show`; an admin can change them."
	}
	ue := command.NewUserError(msg, hint)
	s := &apiStatus{Status: status, Code: e.Error.Code}
	if e.Error.Details != nil {
		s.Sharing, _ = (*e.Error.Details)["sharing"].(string)
	}
	ue.Err = s
	return ue
}

// unreadable is the error for a response that was cut off.
func unreadable(err error) error {
	ue := command.NewUserError("can't read the server's response: "+err.Error(), "")
	ue.Err = &netError{err: err}
	return ue
}

// netError is a failure to reach the server or read its answer, under
// the UserError send or call returns.
type netError struct{ err error }

func (e *netError) Error() string { return e.err.Error() }

func (e *netError) Unwrap() error { return e.err }

// apiStatus is the status and code of an error response, under the
// UserError apiError returns.
type apiStatus struct {
	Status int
	Code   string
	// Sharing is the code a key_shared error gives.
	Sharing string
}

func (e *apiStatus) Error() string { return fmt.Sprintf("%d %s", e.Status, e.Code) }

// isStatus reports whether err is an error response with the status.
func isStatus(err error, status int) bool {
	s, ok := errors.AsType[*apiStatus](err)
	return ok && s.Status == status
}

// resolveGroup returns the id of the group named by arg, an id or a name.
func (c *apiCommand) resolveGroup(arg string) (string, error) {
	var list gen.GroupList
	if err := c.call(http.MethodGet, "/api/admin/groups", nil, &list); err != nil {
		return "", err
	}
	for _, g := range list.Items {
		if g.Id == arg || strings.EqualFold(g.Name, arg) {
			return g.Id, nil
		}
	}
	return "", command.NewUserError(fmt.Sprintf("no group %q", arg), "List groups with `tidepool groups list`.")
}

// resolveSet returns the permission set named by arg, an id or a name.
func (c *apiCommand) resolveSet(arg string) (gen.PermissionSet, error) {
	var list gen.PermissionSetList
	if err := c.call(http.MethodGet, "/api/admin/permission-sets", nil, &list); err != nil {
		return gen.PermissionSet{}, err
	}
	for _, s := range list.Items {
		if s.Id == arg || (strings.EqualFold(s.Name, arg) && !boolValue(s.HiddenByConfig)) {
			return s, nil
		}
	}
	return gen.PermissionSet{}, command.NewUserError(fmt.Sprintf("no permission set %q", arg), "List sets with `tidepool permission-sets list`.")
}

// resolveUser returns the id of the user named by arg, an id or a
// username.
func (c *apiCommand) resolveUser(arg string) (string, error) {
	cursor := ""
	for {
		path := "/api/users?limit=200"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		var page gen.UserPage
		if err := c.call(http.MethodGet, path, nil, &page); err != nil {
			return "", err
		}
		for _, u := range page.Items {
			if u.Id == arg || strings.EqualFold(u.Username, arg) {
				return u.Id, nil
			}
		}
		if page.NextCursor == nil {
			return "", command.NewUserError(fmt.Sprintf("no user %q", arg), "")
		}
		cursor = *page.NextCursor
	}
}

// optional returns a pointer to the flag's value when it was passed.
func optional(f *flag.FlagSet, name string, v string) *string {
	if f.Changed(name) {
		return &v
	}
	return nil
}

// stringValue returns *s, or "" for nil.
func stringValue(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// boolValue returns *b, or false for nil.
func boolValue(b *bool) bool {
	return b != nil && *b
}

// timeValue formats *t, or "-" for nil.
func timeValue(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}
