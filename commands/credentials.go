package commands

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
)

// credentials are the tokens `tidepool login` saved (PRD §7.26.3), by the
// server each is for.
type credentials struct {
	// Default is the server used when none is named: the one signed in
	// to last.
	Default string                `json:"default,omitempty"`
	Servers map[string]savedToken `json:"servers"`
}

// savedToken is a server's saved token.
type savedToken struct {
	Token     string    `json:"token"`
	TokenID   string    `json:"token_id"`
	Username  string    `json:"username"`
	Scope     string    `json:"scope"`
	ExpiresAt time.Time `json:"expires_at"`
}

// serverKey is the form of a server's URL its token is saved under: the
// scheme and host in lower case, without a default port or a trailing
// slash. baseURL checked the URL.
func serverKey(server string) string {
	u, err := url.Parse(server)
	if err != nil {
		return server
	}
	scheme, host := strings.ToLower(u.Scheme), strings.ToLower(u.Host)
	switch scheme {
	case "https":
		host = strings.TrimSuffix(host, ":443")
	case "http":
		host = strings.TrimSuffix(host, ":80")
	}
	return scheme + "://" + host + strings.TrimRight(u.EscapedPath(), "/")
}

// credentialsPath is where the tokens are saved: credentials.json in
// $XDG_CONFIG_HOME/tidepool, or in ~/.config/tidepool, on Linux and macOS
// alike.
func (c *apiCommand) credentialsPath() (string, error) {
	dir, err := command.ConfigDir(c.AppName())
	if err != nil {
		return "", command.NewUserError("can't find where tokens are saved: "+err.Error(), "Set HOME or XDG_CONFIG_HOME.")
	}
	return filepath.Join(dir, "credentials.json"), nil
}

// readCredentials reads the saved tokens; there are none without the
// file. A file, or a folder, that other users could have read or changed
// is refused.
func (c *apiCommand) readCredentials() (credentials, error) {
	creds := credentials{Servers: map[string]savedToken{}}
	path, err := c.credentialsPath()
	if err != nil {
		return creds, err
	}
	if info, err := os.Stat(filepath.Dir(path)); err == nil && info.Mode().Perm()&0o022 != 0 {
		return creds, command.NewUserError(fmt.Sprintf("other users can change %s, which holds your saved tokens", filepath.Dir(path)),
			"Restrict it with chmod 700, then sign in again with `tidepool login --server <url>`.")
	}
	f, err := os.Open(path) //nolint:gosec // G304: the user's own configuration folder
	if errors.Is(err, fs.ErrNotExist) {
		return creds, nil
	}
	if err != nil {
		return creds, command.NewUserError("can't read the saved tokens: "+err.Error(), "")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return creds, command.NewUserError("can't read the saved tokens: "+err.Error(), "")
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return creds, command.NewUserError(fmt.Sprintf("%s holds your saved tokens, and other users can read or change it", path),
			"Restrict it with chmod 600. If someone may have read it, revoke the tokens on your Account page.")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxResponseBody))
	if err == nil {
		err = json.Unmarshal(data, &creds)
	}
	if err != nil {
		return creds, command.NewUserError(fmt.Sprintf("can't read the saved tokens in %s: %v", path, err),
			"Move the file away and sign in again with `tidepool login --server <url>`.")
	}
	if creds.Servers == nil {
		creds.Servers = map[string]savedToken{}
	}
	return creds, nil
}

// changeCredentials reads the saved tokens, lets change edit them and
// replaces the file, holding a lock so that two commands at once don't
// lose each other's change.
func (c *apiCommand) changeCredentials(ctx context.Context, change func(*credentials)) error {
	path, err := c.credentialsPath()
	if err != nil {
		return err
	}
	lock, err := c.LockWait(ctx, "credentials")
	if err != nil {
		return fmt.Errorf("locking the saved tokens: %w", err)
	}
	defer func() { _ = lock.Unlock() }()
	creds, err := c.readCredentials()
	if err != nil {
		return err
	}
	change(&creds)
	if err := writeCredentials(path, creds); err != nil {
		return command.NewUserError("can't save the tokens: "+err.Error(), "")
	}
	return nil
}

// writeCredentials replaces the file at path, which only the user can
// read, in one rename.
func writeCredentials(path string, creds credentials) error {
	// Strings, times and a map of them always encode.
	data, _ := json.MarshalIndent(creds, "", "  ")
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// CreateTemp makes the file with mode 0600.
	f, err := os.CreateTemp(dir, ".credentials-*")
	if err != nil {
		return err
	}
	_, err = f.Write(append(data, '\n'))
	err = errors.Join(err, f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}
