package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpguts"

	"reverseproxy/internal/config"
	"reverseproxy/internal/model"
	"reverseproxy/internal/store"
)

// CookiePrefix marks the proxy's own cookies. They are never sent to a target,
// and a target may not set them.
const CookiePrefix = "rpd_"

// AppProxy is the running proxy for one app.
type AppProxy struct {
	App model.App

	cfg          *config.Config
	target       *url.URL
	targetOrigin string // https://app.example.com
	basePath     string // path part of the target URL, "" or "/base"
	prefix       string // public path prefix, "" or "/slug"
	mapPaths     bool   // paths on the target and on the public host differ
	publicOrigin string
	publicURL    string
	urls         urlReplacer

	rp        *httputil.ReverseProxy
	transport *browserTransport
	limiter   *limiter
	log       func(store.LogEntry)
	stats     *stats

	ctx    context.Context // ends when the app is disabled or deleted
	cancel context.CancelFunc
}

type ctxKey struct{}

type reqInfo struct {
	clientIP string
	client   context.Context // the visitor's own context
	diag     *diagInfo
}

var errHTTPSRequired = errors.New("the target redirects http to https: change the target URL to https://")

func newAppProxy(cfg *config.Config, a model.App, log func(store.LogEntry)) (*AppProxy, error) {
	target, err := url.Parse(a.TargetURL)
	if err != nil {
		return nil, fmt.Errorf("app %q: %w", a.Name, err)
	}
	p := &AppProxy{
		App: a, cfg: cfg, log: log, stats: &stats{},
		target:       target,
		targetOrigin: target.Scheme + "://" + target.Host,
		basePath:     target.EscapedPath(),
		prefix:       a.Prefix(),
		publicOrigin: a.PublicOrigin(cfg),
		publicURL:    a.PublicURL(cfg),
	}
	p.mapPaths = p.basePath != "" || (p.prefix != "" && a.StripPrefix)
	p.urls = newURLReplacer(target.Host, p.basePath, p.publicURL)
	p.ctx, p.cancel = context.WithCancel(context.Background())
	if a.RateLimitRPM > 0 {
		p.limiter = newLimiter(a.RateLimitRPM)
	}
	if p.transport, err = newBrowserTransport(cfg, a); err != nil {
		return nil, fmt.Errorf("app %q: %w", a.Name, err)
	}
	p.rp = &httputil.ReverseProxy{
		Transport:      p.transport,
		Rewrite:        p.rewriteRequest,
		ModifyResponse: p.modifyResponse,
		ErrorHandler:   p.handleError,
		FlushInterval:  -1, // flush every write: needed for SSE and streamed JSON
		BufferPool:     buffers{},
		ErrorLog:       slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
	}
	return p, nil
}

func (p *AppProxy) PublicURL() string { return p.publicURL }
func (p *AppProxy) Prefix() string    { return p.prefix }

// ServeHTTP proxies one request. Access control has already happened.
func (p *AppProxy) ServeHTTP(w http.ResponseWriter, r *http.Request, clientIP string) {
	start := time.Now()
	rec := &recorder{ResponseWriter: w}
	diag := &diagInfo{reqHost: r.Host}
	defer func() {
		p.stats.requests.Add(1)
		if rec.status == 0 { // nothing went through WriteHeader
			rec.status = 499
			if isWebSocket(r) {
				rec.status = http.StatusSwitchingProtocols
			}
		}
		duration := time.Since(start).Milliseconds()
		note := describeFailure(diag)
		if p.App.AccessLog {
			p.log(store.LogEntry{
				AppID: p.App.ID, Time: start, IP: clientIP, Method: r.Method, Path: truncate(r.URL.Path, 512),
				Status: rec.status, TargetStatus: diag.upstreamStatus, Note: truncate(note, 300),
				Bytes: rec.bytes, DurationMS: duration,
			})
		}
		p.logRequest(r, clientIP, rec, diag, note, duration)
	}()

	if p.limiter != nil && !p.limiter.allow(clientIP) {
		rec.Header().Set("Retry-After", "10")
		ErrorPage(rec, r, http.StatusTooManyRequests, "Too many requests", "Wait a moment, then try again.")
		return
	}
	if !p.App.WebSocket && isWebSocket(r) {
		ErrorPage(rec, r, http.StatusForbidden, "WebSockets are off", "WebSocket support is turned off for this app.")
		return
	}
	if p.App.MaxBodyMB > 0 {
		limit := int64(p.App.MaxBodyMB) << 20
		if r.ContentLength > limit {
			p.tooLarge(rec, r)
			return
		}
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
	}
	if p.App.HideFavicon && p.isFaviconRequest(r) {
		p.serveFavicon(rec, r)
		return
	}
	if p.App.Stealth && strings.HasPrefix(r.URL.EscapedPath(), p.extPrefix()) {
		p.serveExternal(rec, r, diag)
		return
	}

	ctx, cancel := context.WithCancel(context.WithValue(r.Context(), ctxKey{}, reqInfo{clientIP, r.Context(), diag}))
	defer cancel()
	stop := context.AfterFunc(p.ctx, cancel)
	defer stop()
	p.rp.ServeHTTP(rec, r.WithContext(ctx))
}

// ---- request ----

func (p *AppProxy) rewriteRequest(pr *httputil.ProxyRequest) {
	in, out := pr.In, pr.Out
	info, _ := in.Context().Value(ctxKey{}).(reqInfo)

	path := in.URL.EscapedPath()
	if p.prefix != "" && p.App.StripPrefix {
		path = strings.TrimPrefix(path, p.prefix)
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	setEscapedPath(out.URL, p.basePath+path)
	out.URL.Scheme, out.URL.Host = p.target.Scheme, p.target.Host
	out.URL.RawQuery, out.URL.ForceQuery = in.URL.RawQuery, in.URL.ForceQuery
	out.Host = p.target.Host

	h := out.Header
	stripOwnCookies(h)
	if p.App.Stealth {
		decodeStealthCookies(h)
	}
	for name := range h {
		// Details added by whatever sits in front of us. Cloudflare-hosted
		// targets reject requests that already carry Cf-* headers.
		if strings.HasPrefix(name, "Cf-") || strings.HasPrefix(name, "X-Railway-") || name == "Cdn-Loop" || name == "Via" || name == "X-Request-Start" || name == "X-Real-Ip" || name == "True-Client-Ip" {
			delete(h, name)
		}
	}
	if p.App.ForwardHeaders {
		// The target knows it is behind a proxy, so Origin and Referer stay public.
		h.Set("X-Forwarded-For", info.clientIP)
		h.Set("X-Forwarded-Host", in.Host)
		h.Set("X-Forwarded-Proto", p.cfg.PublicScheme)
		if p.prefix != "" {
			h.Set("X-Forwarded-Prefix", p.prefix)
		}
	} else {
		// The target must see a request that looks first-party, or its CSRF
		// and WebSocket origin checks fail.
		if h.Get("Origin") == p.publicOrigin {
			h.Set("Origin", p.targetOrigin)
		}
		if ref := h.Get("Referer"); ref != "" {
			if ref = p.targetReferer(ref); ref == "" {
				h.Del("Referer")
			} else {
				h.Set("Referer", ref)
			}
		}
	}

	applyFilter(h, p.App.RequestFilter, requestEssentials)

	p.setCustomHeaders(out)
	if info.diag != nil {
		info.diag.reqHost = out.Host
		info.diag.reqURL = out.URL.String()
		info.diag.reqHeader = out.Header.Clone()
	}
}

func (p *AppProxy) setCustomHeaders(r *http.Request) {
	for _, c := range p.App.RequestHeaders {
		if strings.EqualFold(c.Name, "Host") {
			r.Host = c.Value
		} else {
			r.Header.Set(c.Name, c.Value)
		}
	}
}

// targetReferer maps a public Referer to the target's address. Referers from
// other hosts of this proxy are dropped so apps do not learn about each other.
func (p *AppProxy) targetReferer(ref string) string {
	u, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	if rest, ok := strings.CutPrefix(ref, p.publicURL); ok && (rest == "" || strings.IndexByte("/?#", rest[0]) >= 0) {
		if p.prefix != "" && !p.App.StripPrefix {
			rest = p.prefix + rest
		}
		return p.targetOrigin + p.basePath + rest
	}
	if p.cfg.OwnHost(u.Hostname()) {
		return ""
	}
	return ref
}

// ---- response ----

func (p *AppProxy) modifyResponse(res *http.Response) error {
	h := res.Header
	p.stats.ok()
	var diag *diagInfo
	if info, ok := res.Request.Context().Value(ctxKey{}).(reqInfo); ok {
		diag = info.diag
	}
	if diag != nil {
		diag.upstreamStatus = res.StatusCode
		diag.respHeader = h.Clone()
	}

	// These describe the target's own domain and would be wrong on ours.
	h.Del("Alt-Svc")
	h.Del("Strict-Transport-Security")
	if p.prefix != "" {
		h.Del("Clear-Site-Data") // would wipe every app on the shared host
		if h.Get("Service-Worker-Allowed") != "" {
			h.Set("Service-Worker-Allowed", p.prefix+"/")
		}
	}

	if loc := h.Get("Location"); loc != "" {
		if p.redirectsToHTTPS(res, loc) {
			return errHTTPSRequired
		}
		h.Set("Location", p.publicLocation(loc))
	}
	if loc := h.Get("Content-Location"); loc != "" {
		h.Set("Content-Location", p.publicLocation(loc))
	}
	if v := h.Get("Refresh"); v != "" {
		h.Set("Refresh", p.mapRefresh(v))
	}
	if cookies := h["Set-Cookie"]; len(cookies) > 0 {
		kept := make([]string, 0, len(cookies))
		for _, c := range cookies {
			if c, ok := p.publicCookie(c); ok {
				kept = append(kept, c)
			}
		}
		h["Set-Cookie"] = kept
	}
	if h.Get("Access-Control-Allow-Origin") == p.targetOrigin {
		h.Set("Access-Control-Allow-Origin", p.publicOrigin)
	}
	if v := h.Get("Content-Disposition"); v != "" {
		h.Set("Content-Disposition", p.rewriteContentDisposition(v))
	}
	for _, name := range []string{"Content-Security-Policy", "Content-Security-Policy-Report-Only"} {
		for i, v := range h[name] {
			h[name][i] = p.publicCSP(v)
		}
	}

	if p.App.RewriteBody || p.App.PageTitle != "" || p.App.HideFavicon || p.App.Stealth {
		if err := p.rewriteBody(res); err != nil {
			return fmt.Errorf("read response body: %w", err)
		}
	}
	if diag != nil && res.StatusCode >= 400 {
		diag.snippet = captureSnippet(res, 16<<10)
	}
	p.stripStealthResponseHeaders(h)
	applyFilter(h, p.App.ResponseFilter, responseEssentials)
	return nil
}

// publicPath maps a path on the target to a path on the public host. ok is
// false when the path lies outside the proxied part of the target.
func (p *AppProxy) publicPath(path string) (string, bool) {
	if path == "" {
		path = "/"
	}
	if p.basePath != "" {
		rest, ok := strings.CutPrefix(path, p.basePath)
		if !ok || (rest != "" && rest[0] != '/') {
			return "", false
		}
		if path = rest; path == "" {
			path = "/"
		}
	}
	if p.prefix != "" && !p.App.StripPrefix {
		return path, true // the target already uses the prefix itself
	}
	return p.prefix + path, true
}

// publicLocation rewrites a redirect target. Redirects to other hosts, such as
// an SSO provider, are left alone.
func (p *AppProxy) publicLocation(loc string) string {
	u, err := url.Parse(loc)
	if err != nil {
		return loc
	}
	if u.Host == "" {
		if u.Scheme != "" || !strings.HasPrefix(loc, "/") {
			return loc // relative to the current page, already right
		}
	} else if !p.isTargetHost(u) {
		return loc
	}
	path, ok := p.publicPath(u.EscapedPath())
	if !ok {
		if u.Host == "" {
			return p.targetOrigin + loc
		}
		return loc
	}
	tail := ""
	if u.RawQuery != "" || u.ForceQuery {
		tail = "?" + u.RawQuery
	}
	if u.Fragment != "" {
		tail += "#" + u.EscapedFragment()
	}
	return p.publicOrigin + path + tail
}

func (p *AppProxy) isTargetHost(u *url.URL) bool {
	scheme := u.Scheme
	if scheme == "" {
		scheme = p.target.Scheme
	}
	host := strings.ToLower(u.Host)
	switch scheme {
	case "https":
		host = strings.TrimSuffix(host, ":443")
	case "http":
		host = strings.TrimSuffix(host, ":80")
	default:
		return false
	}
	return host == p.target.Host
}

// redirectsToHTTPS spots a target that only upgrades http to https. Mapping
// that redirect back to the public URL would loop forever.
func (p *AppProxy) redirectsToHTTPS(res *http.Response, loc string) bool {
	u, err := url.Parse(loc)
	if err != nil || p.target.Scheme != "http" || u.Scheme != "https" || !p.isTargetHost(u) {
		return false
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return path == res.Request.URL.EscapedPath() && u.RawQuery == res.Request.URL.RawQuery
}

func (p *AppProxy) mapRefresh(v string) string {
	i := strings.Index(strings.ToLower(v), "url=")
	if i < 0 {
		return v
	}
	return v[:i+4] + p.publicLocation(strings.Trim(v[i+4:], `'" `))
}

// ---- errors ----

func (p *AppProxy) handleError(w http.ResponseWriter, r *http.Request, err error) {
	info, _ := r.Context().Value(ctxKey{}).(reqInfo)
	if info.diag != nil {
		info.diag.upstreamErr = err.Error()
	}
	var tooBig *http.MaxBytesError
	var netErr net.Error
	switch {
	case errors.As(err, &tooBig):
		p.tooLarge(w, r)
	case info.client != nil && info.client.Err() != nil:
		// The visitor left. Nobody reads this; 499 is for the access log.
		w.WriteHeader(499)
	case p.ctx.Err() != nil:
		ErrorPage(w, r, http.StatusServiceUnavailable, "This app is turned off", "It was turned off in the proxy dashboard.")
	case errors.As(err, &netErr) && netErr.Timeout():
		p.stats.fail(err)
		ErrorPage(w, r, http.StatusGatewayTimeout, "The app took too long to answer", "Try again. If it keeps happening, raise the timeout in the proxy dashboard.")
	default:
		p.stats.fail(err)
		ErrorPage(w, r, http.StatusBadGateway, "The app could not be reached", "The proxy is running, but the target did not answer. The dashboard shows the exact error.")
	}
}

func (p *AppProxy) tooLarge(w http.ResponseWriter, r *http.Request) {
	ErrorPage(w, r, http.StatusRequestEntityTooLarge, "That upload is too large",
		fmt.Sprintf("This app accepts up to %d MB per request.", p.App.MaxBodyMB))
}

// ---- helpers ----

func isWebSocket(r *http.Request) bool {
	return httpguts.HeaderValuesContainsToken(r.Header["Connection"], "upgrade") &&
		strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

func setEscapedPath(u *url.URL, escaped string) {
	path, err := url.PathUnescape(escaped)
	if err != nil {
		path = escaped
	}
	u.Path, u.RawPath = path, escaped // Go ignores RawPath when it is redundant
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}

// recorder notes status and size for the access log. Unwrap keeps Flush and
// Hijack available to the standard library.
type recorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (r *recorder) WriteHeader(code int) {
	if r.status == 0 && code >= 200 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

type buffers struct{}

var bufPool = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

func (buffers) Get() []byte  { return *bufPool.Get().(*[]byte) }
func (buffers) Put(b []byte) { bufPool.Put(&b) }
