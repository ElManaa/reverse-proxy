package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"reverseproxy/internal/model"
	"reverseproxy/internal/proxy"
	"reverseproxy/internal/store"
	"reverseproxy/internal/web"
)

const maxAPIBody = 5 << 20

// userError is a problem the person using the dashboard can fix.
type userError struct {
	code int
	msg  string
}

func (e userError) Error() string { return e.msg }

func bad(err error) error { return userError{http.StatusBadRequest, err.Error()} }

type apiFunc func(w http.ResponseWriter, r *http.Request) (any, error)

func (s *Server) adminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(web.Files()))
	mux.HandleFunc("GET /gate", s.handleGate)

	mux.Handle("POST /api/login", s.api(s.login))
	mux.Handle("GET /api/me", s.api(s.me))
	mux.Handle("POST /api/logout", s.api(s.private(s.logout)))
	mux.Handle("GET /api/apps", s.api(s.private(s.listApps)))
	mux.Handle("POST /api/apps", s.api(s.private(s.createApp)))
	mux.Handle("PUT /api/apps/{id}", s.api(s.private(s.updateApp)))
	mux.Handle("DELETE /api/apps/{id}", s.api(s.private(s.deleteApp)))
	mux.Handle("POST /api/apps/{id}/enabled", s.api(s.private(s.setEnabled)))
	mux.Handle("POST /api/apps/{id}/check", s.api(s.private(s.checkApp)))
	mux.Handle("GET /api/apps/{id}/logs", s.api(s.private(s.appLogs)))
	mux.Handle("GET /api/export", s.api(s.private(s.exportConfig)))
	mux.Handle("POST /api/import", s.api(s.private(s.importConfig)))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-cache")

		// Proxied apps live on sibling subdomains. Browsers call those
		// same-site and send our cookie along, so SameSite alone is not enough.
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !s.sameOrigin(r) {
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) sameOrigin(r *http.Request) bool {
	if o := r.Header.Get("Origin"); o != "" {
		return o == s.cfg.AdminOrigin()
	}
	site := r.Header.Get("Sec-Fetch-Site")
	return site == "" || site == "same-origin" // "" is a script such as curl
}

func (s *Server) api(f apiFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxAPIBody)
		w.Header().Set("Cache-Control", "no-store")
		v, err := f(w, r)
		code := http.StatusOK
		if err != nil {
			var ue userError
			switch {
			case errors.As(err, &ue):
				code = ue.code
			case errors.Is(err, store.ErrNotFound):
				code, ue.msg = http.StatusNotFound, "That app no longer exists."
			case errors.Is(err, store.ErrConflict):
				code, ue.msg = http.StatusConflict, err.Error()
			default:
				slog.Error("api", "path", r.URL.Path, "err", err)
				code, ue.msg = http.StatusInternalServerError, "The server hit an error. Check its log for details."
			}
			v = map[string]string{"error": ue.msg}
		}
		if v == nil {
			v = map[string]bool{"ok": true}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	})
}

func (s *Server) private(f apiFunc) apiFunc {
	return func(w http.ResponseWriter, r *http.Request) (any, error) {
		if _, ok := s.session(r); !ok {
			return nil, userError{http.StatusUnauthorized, "Log in to continue."}
		}
		return f(w, r)
	}
}

func readJSON(r *http.Request, v any) error {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		return userError{http.StatusBadRequest, "The request is not valid JSON."}
	}
	return nil
}

// ---- session ----

func (s *Server) login(w http.ResponseWriter, r *http.Request) (any, error) {
	ip := s.clientIP(r)
	if !s.logins.try(ip) {
		return nil, userError{http.StatusTooManyRequests, "Too many wrong passwords. Wait 15 minutes, then try again."}
	}
	var in struct {
		Password string `json:"password"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if !s.auth.CheckPassword(in.Password) {
		slog.Warn("failed login", "ip", ip)
		return nil, userError{http.StatusUnauthorized, "That password is not right."}
	}
	s.logins.clear(ip)
	token, exp, err := s.auth.Start()
	if err != nil {
		return nil, err
	}
	s.setSessionCookie(w, token, exp)
	return nil, nil
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) (any, error) {
	if c, ok := s.session(r); ok {
		if err := s.auth.End(c.Session); err != nil {
			return nil, err
		}
	}
	s.setSessionCookie(w, "", time.Unix(1, 0))
	return nil, nil
}

func (s *Server) setSessionCookie(w http.ResponseWriter, value string, exp time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: s.sessionCookie(), Value: value, Path: "/", Expires: exp,
		HttpOnly: true, Secure: s.cfg.Secure(), SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) (any, error) {
	if _, ok := s.session(r); !ok {
		return map[string]any{"logged_in": false}, nil
	}
	defaults, _ := model.Decode([]byte("{}"))
	if !s.cfg.Subdomains {
		defaults.Mode = model.ModePath
	}
	return map[string]any{
		"logged_in":   true,
		"origin":      s.cfg.Origin(s.cfg.BaseDomain),
		"base_domain": s.cfg.BaseDomain,
		"subdomains":  s.cfg.Subdomains,
		"defaults":    defaults,
	}, nil
}

// ---- apps ----

type appView struct {
	model.App
	PublicURL string       `json:"public_url"`
	Health    proxy.Health `json:"health"`
}

func view(p *proxy.AppProxy) appView { return appView{p.App, p.PublicURL(), p.Health()} }

func (s *Server) viewByID(id string) (any, error) {
	p := s.engine.ByID(id)
	if p == nil {
		return nil, store.ErrNotFound
	}
	return view(p), nil
}

func (s *Server) listApps(w http.ResponseWriter, r *http.Request) (any, error) {
	out := []appView{}
	for _, p := range s.engine.All() {
		out = append(out, view(p))
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if a != b {
			return a < b
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (s *Server) readApp(r *http.Request) (model.App, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return model.App{}, bad(err)
	}
	a, err := model.Decode(body)
	if err != nil {
		return a, bad(err)
	}
	if err := a.Normalize(s.cfg); err != nil {
		return a, bad(err)
	}
	return a, nil
}

// save stores one app, applies it and checks the target in the background.
func (s *Server) save(a model.App) (any, error) {
	if err := s.store.SaveApps([]model.App{a}, false); err != nil {
		return nil, err
	}
	if err := s.reload(); err != nil {
		return nil, err
	}
	if p := s.engine.ByID(a.ID); p != nil && a.Enabled {
		go p.Check(s.ctx)
	}
	return s.viewByID(a.ID)
}

func (s *Server) createApp(w http.ResponseWriter, r *http.Request) (any, error) {
	a, err := s.readApp(r)
	if err != nil {
		return nil, err
	}
	s.write.Lock()
	defer s.write.Unlock()
	a.ID = model.NewID()
	a.CreatedAt = time.Now().UTC()
	a.UpdatedAt = a.CreatedAt
	return s.save(a)
}

func (s *Server) updateApp(w http.ResponseWriter, r *http.Request) (any, error) {
	a, err := s.readApp(r)
	if err != nil {
		return nil, err
	}
	s.write.Lock()
	defer s.write.Unlock()
	old, err := s.store.App(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	a.ID, a.CreatedAt, a.UpdatedAt = old.ID, old.CreatedAt, time.Now().UTC()
	return s.save(a)
}

func (s *Server) setEnabled(w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if in.Enabled == nil {
		return nil, userError{http.StatusBadRequest, "Send enabled: true or false."}
	}
	s.write.Lock()
	defer s.write.Unlock()
	a, err := s.store.App(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	a.Enabled, a.UpdatedAt = *in.Enabled, time.Now().UTC()
	return s.save(a)
}

func (s *Server) deleteApp(w http.ResponseWriter, r *http.Request) (any, error) {
	s.write.Lock()
	defer s.write.Unlock()
	if err := s.store.DeleteApp(r.PathValue("id")); err != nil {
		return nil, err
	}
	return nil, s.reload()
}

func (s *Server) checkApp(w http.ResponseWriter, r *http.Request) (any, error) {
	p := s.engine.ByID(r.PathValue("id"))
	if p == nil {
		return nil, store.ErrNotFound
	}
	if p.App.Enabled {
		p.Check(s.ctx)
	}
	return view(p), nil
}

func (s *Server) appLogs(w http.ResponseWriter, r *http.Request) (any, error) {
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit < 1 || limit > 1000 {
		limit = 200
	}
	return s.store.Logs(r.PathValue("id"), limit)
}

// ---- export and import ----

type exportFile struct {
	Version int               `json:"version"`
	Apps    []json.RawMessage `json:"apps"`
}

func (s *Server) exportConfig(w http.ResponseWriter, r *http.Request) (any, error) {
	apps, err := s.store.Apps()
	if err != nil {
		return nil, err
	}
	name := "reverse-proxy-" + time.Now().Format("2006-01-02") + ".json"
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	return map[string]any{"version": 1, "apps": apps}, nil
}

// importConfig adds the apps of an export file. An app with the same public
// address is updated. With ?mode=replace, apps missing from the file are deleted.
func (s *Server) importConfig(w http.ResponseWriter, r *http.Request) (any, error) {
	var in exportFile
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if in.Version != 1 || in.Apps == nil {
		return nil, userError{http.StatusBadRequest, "This is not an export file from this dashboard."}
	}
	s.write.Lock()
	defer s.write.Unlock()
	existing, err := s.store.Apps()
	if err != nil {
		return nil, err
	}
	byAddress := map[string]model.App{}
	for _, a := range existing {
		byAddress[a.Mode+"/"+a.Slug] = a
	}

	now, seen, apps := time.Now().UTC(), map[string]bool{}, []model.App{}
	for i, raw := range in.Apps {
		a, err := model.Decode(raw)
		if err == nil {
			err = a.Normalize(s.cfg)
		}
		if err != nil {
			return nil, userError{http.StatusBadRequest, fmt.Sprintf("App %d (%s): %s Nothing was imported.", i+1, a.Name, err)}
		}
		key := a.Mode + "/" + a.Slug
		if seen[key] {
			return nil, userError{http.StatusBadRequest, fmt.Sprintf("Two apps in the file use the address %q. Nothing was imported.", a.Slug)}
		}
		seen[key] = true
		a.ID, a.CreatedAt, a.UpdatedAt = model.NewID(), now, now
		if old, ok := byAddress[key]; ok {
			a.ID, a.CreatedAt = old.ID, old.CreatedAt
		}
		apps = append(apps, a)
	}
	if err := s.store.SaveApps(apps, r.URL.Query().Get("mode") == "replace"); err != nil {
		return nil, err
	}
	if err := s.reload(); err != nil {
		return nil, err
	}
	for _, a := range apps {
		if p := s.engine.ByID(a.ID); p != nil && a.Enabled {
			go p.Check(s.ctx)
		}
	}
	return map[string]int{"imported": len(apps)}, nil
}
