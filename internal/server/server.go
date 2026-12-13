// Package server routes each request to the dashboard or to a proxied app.
package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"reverseproxy/internal/auth"
	"reverseproxy/internal/config"
	"reverseproxy/internal/proxy"
	"reverseproxy/internal/store"
)

type Server struct {
	ctx    context.Context // ends at shutdown
	cfg    *config.Config
	store  *store.Store
	auth   *auth.Manager
	engine *proxy.Engine
	admin  http.Handler
	logins loginGuard
	write  sync.Mutex // one configuration change at a time
}

func New(ctx context.Context, cfg *config.Config, st *store.Store, am *auth.Manager, en *proxy.Engine) (*Server, error) {
	s := &Server{ctx: ctx, cfg: cfg, store: st, auth: am, engine: en}
	s.admin = s.adminHandler()
	return s, s.reload()
}

// reload reads all apps from the database into the proxy engine.
func (s *Server) reload() error {
	apps, err := s.store.Apps()
	if err != nil {
		return err
	}
	return s.engine.Reload(apps)
}

// ServeHTTP decides by host name. The dashboard has a host of its own, so
// scripts of a proxied app can never act as the dashboard.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r.Host)
	switch {
	case host == s.cfg.AdminHost:
		s.admin.ServeHTTP(w, r)
	case host == s.cfg.BaseDomain:
		s.servePath(w, r)
	default:
		slug, ok := strings.CutSuffix(host, "."+s.cfg.BaseDomain)
		if app := s.engine.BySubdomain(slug); ok && app != nil {
			s.serveApp(w, r, app)
			return
		}
		if isHealthProbe(r) {
			fmt.Fprintln(w, "ok")
			return
		}
		notFound(w, r)
	}
}

// isHealthProbe matches hosting platforms that check the public port. They use
// a host name of their own, so this never hides a path of a proxied app.
func isHealthProbe(r *http.Request) bool {
	return r.Method == http.MethodGet && r.URL.Path == "/healthz"
}

// SetupNotice is all that is served until an admin password exists.
func SetupNotice() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isHealthProbe(r) {
			fmt.Fprintln(w, "ok")
			return
		}
		proxy.ErrorPage(w, r, http.StatusServiceUnavailable, "Almost ready", "Set the ADMIN_PASSWORD variable on the server to at least 12 characters, then restart it.")
	})
}

// servePath handles path mode: https://base-domain/<slug>/...
func (s *Server) servePath(w http.ResponseWriter, r *http.Request) {
	path := r.URL.EscapedPath()
	if app := s.engine.ByPath(firstSegment(path)); app != nil {
		if path == app.Prefix() && app.App.StripPrefix {
			redirect(w, app.Prefix()+"/"+query(r)) // relative links need the slash
			return
		}
		s.serveApp(w, r, app)
		return
	}

	// Scripts often request "/api/..." without knowing about the prefix. The
	// Referer says which app the request came from; 307 keeps method and body.
	if ref, err := url.Parse(r.Referer()); err == nil && strings.EqualFold(ref.Host, r.Host) {
		if app := s.engine.ByPath(firstSegment(ref.EscapedPath())); app != nil && app.App.StripPrefix {
			redirect(w, app.Prefix()+path+query(r))
			return
		}
	}
	if path == "/" {
		redirect(w, s.cfg.AdminOrigin()+"/")
		return
	}
	notFound(w, r)
}

func (s *Server) serveApp(w http.ResponseWriter, r *http.Request, app *proxy.AppProxy) {
	if !app.App.Enabled {
		proxy.ErrorPage(w, r, http.StatusServiceUnavailable, "This app is turned off", "Turn it on in the proxy dashboard to use it.")
		return
	}
	if r.URL.EscapedPath() == app.Prefix()+grantPath {
		s.acceptGrant(w, r, app)
		return
	}
	if app.App.RequireLogin && !s.passesGate(r, app) {
		s.challenge(w, r, app)
		return
	}
	app.ServeHTTP(w, r, s.clientIP(r))
}

// Internal serves the endpoints that must not be reachable from outside.
func (s *Server) Internal() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	// Caddy asks here before it requests a certificate. Without this check
	// anyone could make it order certificates for made-up names.
	mux.HandleFunc("GET /tls-ask", func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.URL.Query().Get("domain"))
		slug, sub := strings.CutSuffix(host, "."+s.cfg.BaseDomain)
		if host == s.cfg.BaseDomain || host == s.cfg.AdminHost || (sub && s.engine.BySubdomain(slug) != nil) {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Error(w, "unknown host", http.StatusNotFound)
	})
	return mux
}

// ---- helpers ----

func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		// The last entry is the one our own front proxy added.
		if v := r.Header.Values(s.cfg.ClientIPHeader); len(v) > 0 {
			list := strings.Split(v[len(v)-1], ",")
			if ip := strings.TrimSpace(list[len(list)-1]); net.ParseIP(ip) != nil {
				return ip
			}
		}
	}
	if ip, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return ip
	}
	return r.RemoteAddr
}

func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

func firstSegment(path string) string {
	seg, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	return seg
}

func query(r *http.Request) string {
	if r.URL.RawQuery == "" {
		return ""
	}
	return "?" + r.URL.RawQuery
}

// redirect is like http.Redirect without its path cleaning.
func redirect(w http.ResponseWriter, to string) {
	w.Header().Set("Location", to)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusTemporaryRedirect)
}

func notFound(w http.ResponseWriter, r *http.Request) {
	proxy.ErrorPage(w, r, http.StatusNotFound, "No app at this address", "Check the address, or add an app for it in the proxy dashboard.")
}
