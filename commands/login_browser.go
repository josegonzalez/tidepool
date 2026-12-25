package commands

import (
	"context"
	"crypto/subtle"
	"errors"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// browserCommands returns the commands that open a URL in a browser on
// this machine, to try in order, or none when there is no browser whose
// way back to this machine would work: over SSH the browser is on another
// machine, and on Linux it needs a display, whatever $BROWSER says.
// $BROWSER is a list of commands separated by colons.
func browserCommands(goos string, getenv func(string) string, lookPath func(string) (string, error)) [][]string {
	if getenv("SSH_CONNECTION") != "" || getenv("SSH_TTY") != "" {
		return nil
	}
	if goos != "darwin" && getenv("DISPLAY") == "" && getenv("WAYLAND_DISPLAY") == "" {
		return nil
	}
	var list [][]string
	for _, b := range strings.Split(getenv("BROWSER"), ":") {
		if argv := strings.Fields(b); len(argv) > 0 {
			list = append(list, argv)
		}
	}
	if len(list) > 0 {
		return list
	}
	name := "xdg-open"
	if goos == "darwin" {
		name = "open"
	}
	path, err := lookPath(name)
	if err != nil {
		return nil
	}
	return [][]string{{path}}
}

// browserArgs puts target in a browser's command: where it has %s, or at
// its end. %% is a percent sign. No shell reads it.
func browserArgs(argv []string, target string) []string {
	args := slices.Clone(argv)
	placed := false
	r := strings.NewReplacer("%%", "%", "%s", target)
	for i, a := range args[1:] {
		placed = placed || strings.Contains(strings.ReplaceAll(a, "%%", ""), "%s")
		args[i+1] = r.Replace(a)
	}
	if !placed {
		args = append(args, target)
	}
	return args
}

// redirectFile writes a page that goes on to target, in a folder only
// the user can read, and returns its file:// URL and what removes it.
// The browser is given the file, not target: other users can read a
// command's arguments, and one could open the approval page first and
// sign this CLI in as themselves.
func redirectFile(target string) (page string, remove func(), err error) {
	// MkdirTemp makes the folder with mode 0700.
	dir, err := os.MkdirTemp("", "tidepool-login-")
	if err != nil {
		return "", nil, err
	}
	remove = func() { _ = os.RemoveAll(dir) }
	path, to := filepath.Join(dir, "login.html"), html.EscapeString(target)
	data := `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>Tidepool CLI</title>
<meta http-equiv="refresh" content="0; url=` + to + `"></head>
<body><p><a href="` + to + `">Approve the sign-in</a></p></body></html>
`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		remove()
		return "", nil, err
	}
	return (&url.URL{Scheme: "file", Path: path}).String(), remove, nil
}

// openBrowser starts the first of the browsers that starts at target,
// without waiting for it.
func openBrowser(browsers [][]string, target string) error {
	var errs []error
	for _, argv := range browsers {
		args := browserArgs(argv, target)
		cmd := exec.Command(args[0], args[1:]...) //nolint:gosec // G204: the user's own browser, with the page redirectFile wrote
		if err := cmd.Start(); err != nil {
			errs = append(errs, err)
			continue
		}
		go func() { _ = cmd.Wait() }()
		return nil
	}
	return errors.Join(errs...)
}

// callbackResult is what the browser came back with: a one-time code, or
// denied.
type callbackResult struct {
	code   string
	denied bool
}

// callbackServer waits on 127.0.0.1 for the browser to come back from
// the approval page.
type callbackServer struct {
	port   int
	result chan callbackResult

	host  string
	state string
	once  sync.Once
	srv   *http.Server
}

// callbackPage is what the browser shows once the CLI has its answer.
const callbackPage = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Tidepool CLI</title></head>
<body><p>You can close this page and go back to your terminal.</p></body></html>
`

// listenCallback starts a server on a random port of 127.0.0.1 that
// takes one return carrying state.
func listenCallback(ctx context.Context, state string) (*callbackServer, error) {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	s := &callbackServer{port: port, result: make(chan callbackResult, 1), state: state,
		host: "127.0.0.1:" + strconv.Itoa(port)}
	s.srv = &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10}
	s.srv.SetKeepAlivesEnabled(false)
	go func() { _ = s.srv.Serve(ln) }()
	return s, nil
}

// close stops listening, letting the answer to the browser finish.
func (s *callbackServer) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = s.srv.Shutdown(ctx)
	_ = s.srv.Close()
}

// ServeHTTP answers the browser's return. Anything else on the machine
// can reach the port, and any page can send a browser to it, so every
// request but the one with this listener's Host and state gets an empty
// 404 and changes nothing. The state is checked before the code is
// looked at.
func (s *callbackServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || r.Method != http.MethodGet || r.Host != s.host || r.URL.Path != "/callback" ||
		subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(s.state)) != 1 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	res := callbackResult{code: q.Get("code"), denied: q.Get("error") != ""}
	taken := false
	if res.denied || res.code != "" {
		s.once.Do(func() { taken = true })
	}
	if !taken {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	_, _ = io.WriteString(w, callbackPage)
	s.result <- res
}
