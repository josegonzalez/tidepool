package server

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"
)

const (
	// readHeaderTimeout bounds how long a client takes to send a
	// request's headers, so idle half-open connections don't pile up.
	readHeaderTimeout = 10 * time.Second
	// idleTimeout closes keep-alive connections that send nothing.
	idleTimeout = 2 * time.Minute
)

// Listeners are the sockets a Server serves on.
type Listeners struct {
	// HTTP is server.http_listen: the UI, the API and /healthz.
	HTTP net.Listener
	// Metrics is server.metrics_listen, or nil when it is off.
	Metrics net.Listener
	// Agent is server.agent_listen, or nil, served with TLS ended here
	// with AgentTLS, within AgentLimits (DefaultAgentLimits when zero).
	Agent       net.Listener
	AgentTLS    *tls.Config
	AgentLimits AgentLimits
}

// Serve serves the router on ls.HTTP and the metrics on ls.Metrics until
// ctx ends or a listener fails, then shuts both down: it stops accepting
// connections and waits for requests in flight, for at most
// shutdownTimeout on the server's clock, after which it closes the
// connections that remain. It returns nil after a shutdown ctx asked for,
// and the listener's error otherwise. Serve closes the listeners.
func (s *Server) Serve(ctx context.Context, ls Listeners, shutdownTimeout time.Duration) error {
	type served struct {
		name string
		srv  *http.Server
		ln   net.Listener
	}
	all := []served{{name: "http", srv: s.httpServer(s.Handler()), ln: ls.HTTP}}
	all[0].srv.ConnContext = ConnContext
	if ls.Metrics != nil {
		all = append(all, served{name: "metrics", srv: s.httpServer(s.MetricsHandler()), ln: ls.Metrics})
	}
	if ls.Agent != nil {
		// The TLS handshake is bounded by agentHandshakeTimeout too.
		ln := tls.NewListener(newAgentListener(ls.Agent, ls.AgentLimits), ls.AgentTLS)
		srv := s.httpServer(s.AgentHandler())
		srv.ReadTimeout = agentReadTimeout
		srv.ReadHeaderTimeout = agentHandshakeTimeout
		srv.ConnContext = agentConnContext
		all = append(all, served{name: "agent", srv: srv, ln: ln})
	}
	errc := make(chan error, len(all))
	for _, sv := range all {
		s.logger.Info("listening", slog.String("listener", sv.name), slog.String("addr", sv.ln.Addr().String()))
		go func() { errc <- sv.srv.Serve(sv.ln) }()
	}

	var err error
	pending := len(all)
	select {
	case <-ctx.Done():
	case err = <-errc:
		pending--
	}

	s.logger.Info("shutting down", slog.String("timeout", shutdownTimeout.String()))
	sctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	deadline := s.clock.AfterFunc(shutdownTimeout, cancel)
	defer deadline.Stop()
	for _, sv := range all {
		if serr := sv.srv.Shutdown(sctx); serr != nil {
			s.logger.Warn("shutdown deadline passed; closing open connections", slog.String("listener", sv.name))
			_ = sv.srv.Close()
		}
	}
	for range pending {
		if serr := <-errc; err == nil {
			err = serr
		}
	}
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	s.logger.Info("stopped")
	return err
}

// httpServer returns an http.Server for h with the server's timeouts.
// There is no write timeout: event streams (§13.11) stay open.
func (s *Server) httpServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		ErrorLog:          slog.NewLogLogger(s.logger.Handler(), slog.LevelWarn),
	}
}
