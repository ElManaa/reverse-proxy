package server

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"reverseproxy/internal/auth"
	"reverseproxy/internal/proxy"
)

// The gate keeps strangers out of apps with "require login" turned on.
//
//  1. A visitor without a pass is sent to the dashboard host (/gate).
//  2. Once logged in there, they return to the app host with a one-minute grant.
//  3. The app host swaps the grant for a cookie that only opens this one app.
//
// The dashboard cookie itself never reaches an app host, so no target and no
// other app can get hold of it.
const grantPath = "/__rpd/auth"

func (s *Server) passesGate(r *http.Request, app *proxy.AppProxy) bool {
	for _, c := range r.CookiesNamed(s.gateCookie(app)) {
		if claims, err := s.auth.Verify(c.Value, auth.KindGate); err == nil && claims.App == app.App.ID {
			return true
		}
	}
	return false
}

func (s *Server) challenge(w http.ResponseWriter, r *http.Request, app *proxy.AppProxy) {
	mode := r.Header.Get("Sec-Fetch-Mode")
	pageLoad := mode == "navigate" || (mode == "" && strings.Contains(r.Header.Get("Accept"), "text/html"))
	if r.Method != http.MethodGet || !pageLoad {
		proxy.ErrorPage(w, r, http.StatusUnauthorized, "Login needed", "Reload the page to log in to the proxy again.")
		return
	}
	rest := strings.TrimPrefix(r.URL.EscapedPath(), app.Prefix())
	q := url.Values{"app": {app.App.ID}, "rd": {rest + query(r)}}
	redirect(w, s.cfg.AdminOrigin()+"/gate?"+q.Encode())
}

// handleGate runs on the dashboard host.
func (s *Server) handleGate(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.session(r)
	if !ok {
		redirect(w, "/?next="+url.QueryEscape(r.URL.RequestURI()))
		return
	}
	app := s.engine.ByID(r.URL.Query().Get("app"))
	if app == nil {
		notFound(w, r)
		return
	}
	grant := s.auth.Sign(auth.Claims{
		Kind: auth.KindGrant, Session: claims.Session, App: app.App.ID,
		Expires: time.Now().Add(time.Minute).Unix(),
	})
	q := url.Values{"token": {grant}, "rd": {r.URL.Query().Get("rd")}}
	redirect(w, app.PublicURL()+grantPath+"?"+q.Encode())
}

// acceptGrant runs on the app host.
func (s *Server) acceptGrant(w http.ResponseWriter, r *http.Request, app *proxy.AppProxy) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	claims, err := s.auth.Verify(r.URL.Query().Get("token"), auth.KindGrant)
	if err != nil || claims.App != app.App.ID {
		proxy.ErrorPage(w, r, http.StatusForbidden, "This login link has expired", "Open the app again to get a new one.")
		return
	}
	exp := time.Now().Add(auth.SessionTTL)
	path := app.Prefix()
	if path == "" {
		path = "/"
	}
	http.SetCookie(w, &http.Cookie{
		Name:    s.gateCookie(app),
		Value:   s.auth.Sign(auth.Claims{Kind: auth.KindGate, Session: claims.Session, App: app.App.ID, Expires: exp.Unix()}),
		Path:    path,
		Expires: exp, HttpOnly: true, Secure: s.cfg.Secure(), SameSite: http.SameSiteLaxMode,
	})
	// PublicURL comes first, so rd can only ever point inside this app.
	rd := r.URL.Query().Get("rd")
	if !strings.HasPrefix(rd, "/") {
		rd = "/"
	}
	redirect(w, app.PublicURL()+rd)
}

// Cookie names. The __Host- prefix stops a proxied app on a sibling subdomain
// from planting a cookie here; browsers only allow it with Secure and Path=/.
func (s *Server) gateCookie(app *proxy.AppProxy) string {
	if s.cfg.Secure() && app.Prefix() == "" {
		return "__Host-" + proxy.CookiePrefix + "gate"
	}
	return proxy.CookiePrefix + "gate"
}

func (s *Server) sessionCookie() string {
	if s.cfg.Secure() {
		return "__Host-" + proxy.CookiePrefix + "session"
	}
	return proxy.CookiePrefix + "session"
}

func (s *Server) session(r *http.Request) (auth.Claims, bool) {
	for _, c := range r.CookiesNamed(s.sessionCookie()) {
		if claims, err := s.auth.Verify(c.Value, auth.KindSession); err == nil {
			return claims, true
		}
	}
	return auth.Claims{}, false
}

// loginGuard blocks an address after too many wrong passwords.
type loginGuard struct {
	mu    sync.Mutex
	fails map[string]*failCount
}

type failCount struct {
	n     int
	until time.Time
}

const (
	maxFails   = 8
	failWindow = 15 * time.Minute
)

// try counts an attempt up front, so parallel guesses cannot slip through.
func (g *loginGuard) try(ip string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	if g.fails == nil {
		g.fails = map[string]*failCount{}
	}
	for k, f := range g.fails {
		if now.After(f.until) {
			delete(g.fails, k)
		}
	}
	f := g.fails[ip]
	if f == nil {
		f = &failCount{until: now.Add(failWindow)}
		g.fails[ip] = f
	}
	f.n++
	return f.n <= maxFails
}

func (g *loginGuard) clear(ip string) {
	g.mu.Lock()
	delete(g.fails, ip)
	g.mu.Unlock()
}
