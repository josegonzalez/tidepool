//go:build uitest

package commands

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// uiTestDial stands in for the agents' tunnels in the browser tests: the
// gateway reaches every server at one sshd of its own, in the process,
// whose host key it reports as the server's agent would, so the web
// terminal (§7.14) reaches a shell without an instance. The sshd takes
// any certificate and runs uiTestShell. Each registered host has an sshd
// and so a key of its own, which an admin accepts, as for a host without
// an agent.
func uiTestDial(keys *hostkeys.Service, _ gateway.Dialer) gateway.Dialer {
	var (
		once  sync.Once
		addr  string
		host  string
		err   error
		mu    sync.Mutex
		hosts = map[string]string{}
	)
	registered := func(id string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if a := hosts[id]; a != "" {
			return a, nil
		}
		a, _, err := startUITestSSHD()
		hosts[id] = a
		return a, err
	}
	return func(ctx context.Context, t gateway.Target) (net.Conn, error) {
		var d net.Dialer
		if t.Agent.Kind == pki.KindHost {
			a, err := registered(t.Agent.ID)
			if err != nil {
				return nil, err
			}
			return d.DialContext(ctx, "tcp", a)
		}
		once.Do(func() { addr, host, err = startUITestSSHD() })
		if err != nil {
			return nil, err
		}
		if err := keys.Report(ctx, t.Agent, []string{host}); err != nil {
			return nil, err
		}
		return d.DialContext(ctx, "tcp", addr)
	}
}

// startUITestSSHD starts the browser tests' sshd and returns its address
// and its host key in authorized_keys form.
func startUITestSSHD() (string, string, error) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromSigner(priv)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
		return &ssh.Permissions{}, nil
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveUITestSSH(c, cfg)
		}
	}()
	return ln.Addr().String(), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), nil
}

func serveUITestSSH(c net.Conn, cfg *ssh.ServerConfig) {
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		_ = c.Close()
		return
	}
	defer func() { _ = sc.Close() }()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.Prohibited, "sessions only")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			for req := range creqs {
				switch req.Type {
				case "shell":
					_ = req.Reply(true, nil)
					go uiTestShell(ch, sc.User())
				case "pty-req", "env", "window-change":
					_ = req.Reply(true, nil)
				default:
					_ = req.Reply(false, nil)
				}
			}
		}()
	}
}

// uiTestShell is a tiny line shell: it echoes what is typed, showing
// control characters in caret notation (^C, ^[), answers a line with
// "you typed: <line>", "link <address>" with a link there, and exits with
// status 0 on "exit".
func uiTestShell(ch ssh.Channel, login string) {
	defer func() { _ = ch.Close() }()
	prompt := "\x1b[32m" + login + "@web\x1b[0m:~$ "
	_, _ = io.WriteString(ch, "Welcome to the test shell.\r\n"+prompt)
	var line strings.Builder
	buf := make([]byte, 256)
	for {
		n, err := ch.Read(buf)
		if err != nil {
			return
		}
		for _, b := range buf[:n] {
			switch {
			case b == '\r':
				text := line.String()
				line.Reset()
				if text == "exit" {
					_, _ = io.WriteString(ch, "\r\nlogout\r\n")
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
					return
				}
				if to, ok := strings.CutPrefix(text, "link "); ok {
					_, _ = fmt.Fprintf(ch, "\r\n\x1b]8;;%s\x1b\\a link\x1b]8;;\x1b\\\r\n%s", to, prompt)
					continue
				}
				if len(text) > 200 {
					// A paste: its length, not its text.
					_, _ = fmt.Fprintf(ch, "\r\nyou typed %d characters\r\n%s", len(text), prompt)
					continue
				}
				_, _ = fmt.Fprintf(ch, "\r\nyou typed: %s\r\n%s", text, prompt)
			case b == 0x7f:
				if s := line.String(); s != "" {
					line.Reset()
					line.WriteString(s[:len(s)-1])
					_, _ = io.WriteString(ch, "\b \b")
				}
			case b < 0x20:
				shown := "^" + string(rune(b+'@'))
				line.WriteString(shown)
				_, _ = io.WriteString(ch, shown)
			default:
				line.WriteByte(b)
				_, _ = ch.Write([]byte{b})
			}
		}
	}
}
