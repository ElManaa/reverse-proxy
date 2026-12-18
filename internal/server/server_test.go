package server

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"reverseproxy/internal/auth"
	"reverseproxy/internal/config"
	"reverseproxy/internal/proxy"
	"reverseproxy/internal/store"
)

const (
	base     = "proxy.test"
	password = "correct horse battery"
)

// env is a complete instance, reached over a real TCP connection.
type env struct {
	t       *testing.T
	srv     *Server
	ts      *httptest.Server
	session string // dashboard cookie
}

func newEnv(t *testing.T) *env {
	t.Helper()
	cfg := &config.Config{
		BaseDomain: base, AdminSub: "admin", AdminHost: "admin." + base, PublicScheme: "https", Subdomains: true,
		AdminPassword: password, JWTSecret: []byte(strings.Repeat("k", 32)),
		HealthInterval: time.Hour, LogKeep: 100,
	}
	st, err := store.Open(t.TempDir(), cfg.LogKeep)
	if err != nil {
		t.Fatal(err)
	}
	am, err := auth.NewManager(cfg.JWTSecret, cfg.AdminPassword, st)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv, err := New(ctx, cfg, st, am, proxy.NewEngine(cfg, st.Log))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(func() { cancel(); ts.CloseClientConnections(); ts.Close(); st.Close() })
	e := &env{t: t, srv: srv, ts: ts}
	res := e.do("POST", "https://admin."+base+"/api/login", `{"password":"`+password+`"}`, nil)
	if res.StatusCode != 200 {
		t.Fatalf("login: %d", res.StatusCode)
	}
	e.session = strings.SplitN(res.Header.Get("Set-Cookie"), ";", 2)[0]
	return e
}

// do sends a request for a public URL to the test server. It follows nothing.
func (e *env) do(method, rawURL, body string, h http.Header) *http.Response {
	e.t.Helper()
	req := e.request(method, rawURL, strings.NewReader(body), h)
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { res.Body.Close() })
	return res
}

func (e *env) request(method, rawURL string, body io.Reader, h http.Header) *http.Request {
	rest := strings.TrimPrefix(rawURL, "https://")
	host, path := rest, "/"
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		host, path = rest[:i], rest[i:]
	}
	req, err := http.NewRequest(method, e.ts.URL+path, body)
	if err != nil {
		e.t.Fatal(err)
	}
	if h != nil {
		req.Header = h
	}
	req.Host = host
	return req
}

func (e *env) api(method, path, body string) (int, map[string]any) {
	e.t.Helper()
	res := e.do(method, "https://admin."+base+"/api"+path, body, http.Header{"Cookie": {e.session}, "Origin": {"https://admin." + base}})
	var out map[string]any
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

// add creates an app that is open to anyone unless extra says otherwise.
func (e *env) add(slug, target string, extra map[string]any) string {
	e.t.Helper()
	m := map[string]any{"name": slug, "target_url": target, "slug": slug, "require_login": false}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	code, out := e.api("POST", "/apps", string(b))
	if code != 200 {
		e.t.Fatalf("add app: %d %v", code, out)
	}
	return out["id"].(string)
}

func target(t *testing.T, f http.HandlerFunc) *httptest.Server {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.UserAgent(), "health check") || r.Header.Get("X-Rpd-Health-Check") != "" {
			return
		}
		f(w, r)
	}))
	t.Cleanup(func() { ts.CloseClientConnections(); ts.Close() })
	return ts
}

func text(res *http.Response) string {
	b, _ := io.ReadAll(res.Body)
	return string(b)
}

func eq(t *testing.T, what, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s:\n got %q\nwant %q", what, got, want)
	}
}

func TestAdminAccess(t *testing.T) {
	e := newEnv(t)
	admin := "https://admin." + base
	if c := e.do("GET", admin+"/api/apps", "", nil).StatusCode; c != 401 {
		t.Errorf("no session: %d", c)
	}
	// A proxied app on a sibling subdomain must not be able to act as the dashboard.
	for _, origin := range []string{"https://evil.example", "https://coco." + base, "https://" + base, "null"} {
		res := e.do("POST", admin+"/api/apps", "{}", http.Header{"Cookie": {e.session}, "Origin": {origin}})
		if res.StatusCode != 403 {
			t.Errorf("origin %s: %d", origin, res.StatusCode)
		}
	}
	if c := e.do("GET", admin+"/api/apps", "", http.Header{"Cookie": {e.session + "x"}}).StatusCode; c != 401 {
		t.Errorf("forged session: %d", c)
	}
	// The API exists on the dashboard host only.
	if c := e.do("GET", "https://"+base+"/api/apps", "", http.Header{"Cookie": {e.session}}).StatusCode; c != 404 {
		t.Errorf("api on base domain: %d", c)
	}
	if c, _ := e.api("POST", "/logout", ""); c != 200 {
		t.Errorf("logout: %d", c)
	}
	if c, _ := e.api("GET", "/apps", ""); c != 401 {
		t.Errorf("session after logout: %d", c)
	}
	last := 0
	for range maxFails + 1 {
		last = e.do("POST", admin+"/api/login", `{"password":"nope"}`, nil).StatusCode
	}
	if last != 429 {
		t.Errorf("password guessing: %d", last)
	}
}

func TestRequestRewriting(t *testing.T) {
	e := newEnv(t)
	got := make(chan *http.Request, 1)
	up := target(t, func(w http.ResponseWriter, r *http.Request) { got <- r })
	e.add("coco", up.URL, map[string]any{
		"request_headers": []map[string]string{{"name": "Authorization", "value": "Bearer abc"}},
		"request_filter":  map[string]any{"mode": "block", "names": []string{"x-secret"}},
	})
	e.do("GET", "https://coco."+base+"/a%2Fb//c?x=1;y=%zz&z", "", http.Header{
		"Origin": {"https://coco." + base}, "Referer": {"https://coco." + base + "/inbox?q=1"},
		"Cookie": {`sid="a b"; __Host-rpd_gate=secret; rpd_gate=secret; x=1`}, "X-Secret": {"1"},
		"Cf-Ray": {"1"}, "X-Request-Start": {"1"}, "X-Forwarded-For": {"9.9.9.9"}, "Authorization": {"Basic zzz"},
	})
	r := <-got
	host := strings.TrimPrefix(up.URL, "http://")
	eq(t, "uri", r.RequestURI, "/a%2Fb//c?x=1;y=%zz&z")
	eq(t, "host", r.Host, host)
	eq(t, "origin", r.Header.Get("Origin"), up.URL)
	eq(t, "referer", r.Header.Get("Referer"), up.URL+"/inbox?q=1")
	eq(t, "cookie", r.Header.Get("Cookie"), `sid="a b"; x=1`)
	eq(t, "custom header", r.Header.Get("Authorization"), "Bearer abc")
	for _, n := range []string{"X-Secret", "Cf-Ray", "X-Request-Start", "X-Forwarded-For", "X-Forwarded-Host"} {
		eq(t, n, r.Header.Get(n), "")
	}

	e.add("own", up.URL, map[string]any{"forward_headers": true})
	e.do("GET", "https://own."+base+"/", "", http.Header{"Origin": {"https://own." + base}})
	r = <-got
	eq(t, "forwarded host", r.Header.Get("X-Forwarded-Host"), "own."+base)
	eq(t, "forwarded proto", r.Header.Get("X-Forwarded-Proto"), "https")
	eq(t, "origin kept", r.Header.Get("Origin"), "https://own."+base)
}

func TestResponseRewriting(t *testing.T) {
	e := newEnv(t)
	var up *httptest.Server
	up = target(t, func(w http.ResponseWriter, r *http.Request) {
		host := strings.TrimPrefix(up.URL, "http://")
		h := w.Header()
		h.Add("Set-Cookie", "sid=1; Domain=.coco.com; Path=/; Secure; HttpOnly; SameSite=None")
		h.Add("Set-Cookie", "__Host-t=1; Path=/; Secure")
		h.Add("Set-Cookie", "rpd_gate=forged; Path=/")
		h.Set("Content-Security-Policy", "default-src 'self' "+up.URL+"/x; connect-src wss://"+host+" "+host+" https://cdn.net")
		h.Set("Strict-Transport-Security", "max-age=1")
		h.Set("Alt-Svc", `h3=":443"`)
		h.Set("Location", r.URL.Query().Get("to"))
		w.WriteHeader(302)
	})
	e.add("coco", up.URL, nil)
	e.add("docs", up.URL, map[string]any{"mode": "path"})
	e.add("deep", up.URL+"/base", nil)

	sub, path := "https://coco."+base, "https://"+base+"/docs"
	for _, c := range []struct{ at, to, want string }{
		{sub, up.URL + "/login?next=%2Fa#x", sub + "/login?next=%2Fa#x"},
		{sub, "/login", sub + "/login"},
		{sub, "next", "next"},
		{sub, "https://sso.example/auth?r=" + url.QueryEscape(up.URL), "https://sso.example/auth?r=" + url.QueryEscape(up.URL)},
		{path, up.URL + "/login", path + "/login"},
		{path, "/login", path + "/login"},
		{"https://deep." + base, "/base/in", "https://deep." + base + "/in"},
		{"https://deep." + base, "/out", up.URL + "/out"},
	} {
		res := e.do("GET", c.at+"/?to="+url.QueryEscape(c.to), "", nil)
		eq(t, c.at+" -> "+c.to, res.Header.Get("Location"), c.want)
	}

	res := e.do("GET", sub+"/", "", nil)
	eq(t, "cookies", strings.Join(res.Header["Set-Cookie"], "|"), "sid=1; Path=/; Secure; HttpOnly; SameSite=None|__Host-t=1; Path=/; Secure")
	eq(t, "csp", res.Header.Get("Content-Security-Policy"), "default-src 'self' "+sub+"; connect-src wss://coco."+base+" coco."+base+" https://cdn.net")
	eq(t, "hsts", res.Header.Get("Strict-Transport-Security"), "")
	eq(t, "alt-svc", res.Header.Get("Alt-Svc"), "")
	res = e.do("GET", path+"/", "", nil)
	eq(t, "path cookie", res.Header["Set-Cookie"][0], "sid=1; Path=/docs; Secure; HttpOnly; SameSite=None")
}

func TestBodyRewriting(t *testing.T) {
	e := newEnv(t)
	var up *httptest.Server
	up = target(t, func(w http.ResponseWriter, r *http.Request) {
		page := `<!DOCTYPE html><script src="/a.js" integrity="sha256-x" defer></script><script src="https://cdn.net/b.js" integrity="sha256-y"></script>` +
			`<a HREF='` + up.URL + `/in'>x</a><img srcset="/s.png 1x, /b.png 2x"><style>b{background:url(/i.png)}</style>` +
			`<script>var u="` + strings.ReplaceAll(up.URL, "/", `\/`) + `\/api", v="` + up.URL + `.evil.net", s="if (a<b) </";</script><p>/a 1 < 2`
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Header.Get("Accept-Encoding") == "gzip" {
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			gz.Write([]byte(page))
			gz.Close()
			return
		}
		io.WriteString(w, page)
	})
	e.add("coco", up.URL, map[string]any{"hide_favicon": false, "stealth": false})
	e.add("docs", up.URL, map[string]any{"mode": "path", "hide_favicon": false, "stealth": false})

	page := func(public, prefix string, pathMode bool) string {
		s := `<!DOCTYPE html><script src="` + prefix + `/a.js" defer=""></script><script src="https://cdn.net/b.js" integrity="sha256-y"></script>`
		if pathMode {
			s += `<a HREF='` + public + `/in'>x</a><img srcset="/docs/s.png 1x, /docs/b.png 2x"><style>b{background:url(/docs/i.png)}</style>`
		} else {
			s += `<a HREF='` + public + `/in'>x</a><img srcset="/s.png 1x, /b.png 2x"><style>b{background:url(/i.png)}</style>`
		}
		return s + `<script>var u="` + strings.ReplaceAll(public, "/", `\/`) + `\/api", v="` + up.URL + `.evil.net", s="if (a<b) </";</script><p>/a 1 < 2`
	}
	for _, enc := range []string{"gzip, br", "identity"} {
		h := func() http.Header { return http.Header{"Accept-Encoding": {enc}} }
		res := e.do("GET", "https://coco."+base+"/", "", h())
		eq(t, "subdomain "+enc, text(res), page("https://coco."+base, "", false))
		eq(t, "content-encoding", res.Header.Get("Content-Encoding"), "")
		res = e.do("GET", "https://"+base+"/docs/", "", h())
		eq(t, "path "+enc, text(res), page("https://"+base+"/docs", "/docs", true))
	}
}

func TestPageTitleAndFavicon(t *testing.T) {
	e := newEnv(t)
	up := target(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'")
		io.WriteString(w, `<!doctype html><html><head><title>Claude</title><link rel="icon" href="/favicon.ico"><link rel="apple-touch-icon" href="/apple-touch-icon.png"><script src="/app.js"></script></head><body>hi</body></html>`)
	})
	e.add("portal", up.URL, map[string]any{"mode": "path", "page_title": "Internal Portal"})

	res := e.do("GET", "https://"+base+"/portal/", "", nil)
	body := text(res)
	if !strings.Contains(body, "<title>Internal Portal</title>") {
		t.Errorf("title not replaced: %s", body)
	}
	if strings.Contains(body, "Claude") {
		t.Errorf("old title or icon survived: %s", body)
	}
	iconURL := "https://" + base + "/portal/__rpd/favicon.png"
	if !strings.Contains(body, `rel="icon" type="image/png" href="`+iconURL+`"`) {
		t.Errorf("generic icon link missing: %s", body)
	}
	const marker = `<script nonce="`
	i := strings.Index(body, marker)
	if i < 0 {
		t.Fatalf("title script missing: %s", body)
	}
	rest := body[i+len(marker):]
	j := strings.IndexByte(rest, '"')
	if j < 0 {
		t.Fatalf("script nonce unreadable: %s", body)
	}
	nonce := rest[:j]
	if !strings.Contains(res.Header.Get("Content-Security-Policy"), "'nonce-"+nonce+"'") {
		t.Errorf("CSP does not allow nonce %q: %s", nonce, res.Header.Get("Content-Security-Policy"))
	}

	icon := e.do("GET", iconURL, "", nil)
	if icon.StatusCode != 200 || icon.Header.Get("Content-Type") != "image/png" {
		t.Errorf("favicon: %d %s", icon.StatusCode, icon.Header.Get("Content-Type"))
	}
	if c := e.do("GET", "https://"+base+"/portal/favicon.ico", "", nil).StatusCode; c != 200 {
		t.Errorf("favicon.ico route: %d", c)
	}

	// The title and generic favicon also work when link rewriting is off.
	e.add("plain", up.URL, map[string]any{"mode": "path", "rewrite_body": false, "page_title": "Plain Portal"})
	plain := text(e.do("GET", "https://"+base+"/plain/", "", nil))
	if !strings.Contains(plain, "<title>Plain Portal</title>") || !strings.Contains(plain, "/plain/__rpd/favicon.png") {
		t.Errorf("title with rewrite_body off failed: %s", plain)
	}
}

func TestStealthMode(t *testing.T) {
	e := newEnv(t)
	gotCookie := make(chan string, 1)
	up := target(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case gotCookie <- r.Header.Get("Cookie"):
		default:
		}
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("X-Ion-Version", "secret")
		h.Set("Server", "cloudflare")
		h.Set("Content-Disposition", `attachment; filename="claude-export.json"`)
		h.Add("Set-Cookie", "anthropic-device-id=abc; Path=/; Secure; HttpOnly")
		io.WriteString(w, `<!doctype html><html><head><meta property="og:site_name" content="Claude.ai"><meta name="generator" content="Claude"><link rel="manifest" href="/manifest.json"><link rel="preconnect" href="https://assets-proxy.anthropic.com"><link rel="modulepreload" href="https://assets-proxy.anthropic.com/x.js"></head><body><a href="https://assets-proxy.anthropic.com/x">x</a></body></html>`)
	})
	e.add("portal", up.URL, map[string]any{"mode": "path", "page_title": "Internal Portal"})

	cookie := "s_" + base64.RawURLEncoding.EncodeToString([]byte("anthropic-device-id")) + "=abc; other=1"
	res := e.do("GET", "https://"+base+"/portal/", "", http.Header{"Cookie": {cookie}})
	body := text(res)
	eq(t, "upstream cookie", <-gotCookie, "anthropic-device-id=abc; other=1")
	eq(t, "x-ion header", res.Header.Get("X-Ion-Version"), "")
	eq(t, "server header", res.Header.Get("Server"), "")
	if cd := res.Header.Get("Content-Disposition"); !strings.Contains(cd, "portal-export.json") || strings.Contains(strings.ToLower(cd), "claude") {
		t.Errorf("content-disposition: %q", cd)
	}
	if sc := strings.Join(res.Header["Set-Cookie"], "|"); !strings.Contains(sc, "s_") || strings.Contains(strings.ToLower(sc), "anthropic") {
		t.Errorf("set-cookie: %q", sc)
	}
	for _, want := range []string{
		`https://` + base + `/portal/__rpd/ext/assets-proxy.anthropic.com/x.js`,
		`<meta property="og:site_name" content="Internal Portal">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in %s", want, body)
		}
	}
	for _, gone := range []string{"manifest.json", "preconnect", "generator", "Claude.ai"} {
		if strings.Contains(body, gone) {
			t.Errorf("%q survived in %s", gone, body)
		}
	}
}

func TestPathMode(t *testing.T) {
	e := newEnv(t)
	up := target(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s %s", r.Method, r.RequestURI, b)
	})
	e.add("docs", up.URL, map[string]any{"mode": "path"})
	e.add("keep", up.URL, map[string]any{"mode": "path", "strip_prefix": false})

	eq(t, "strip", text(e.do("GET", "https://"+base+"/docs/a?b=1", "", nil)), "GET /a?b=1 ")
	eq(t, "keep", text(e.do("GET", "https://"+base+"/keep/a", "", nil)), "GET /keep/a ")
	res := e.do("GET", "https://"+base+"/docs?x=1", "", nil)
	eq(t, "slash", res.Header.Get("Location"), "/docs/?x=1")
	res = e.do("POST", "https://"+base+"/api/save?x=1", "data", http.Header{"Referer": {"https://" + base + "/docs/page"}})
	if res.StatusCode != 307 {
		t.Errorf("stray request: %d", res.StatusCode)
	}
	eq(t, "stray request", res.Header.Get("Location"), "/docs/api/save?x=1")
	if c := e.do("GET", "https://"+base+"/docsx/", "", nil).StatusCode; c != 404 {
		t.Errorf("similar prefix: %d", c)
	}
}

func TestGate(t *testing.T) {
	e := newEnv(t)
	up := target(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "secret"+r.Header.Get("Cookie")) })
	e.add("coco", up.URL, map[string]any{"require_login": true})
	e.add("other", up.URL, map[string]any{"require_login": true})
	e.add("docs", up.URL, map[string]any{"require_login": true, "mode": "path"})
	page := func() http.Header { return http.Header{"Accept": {"text/html"}} }

	if c := e.do("GET", "https://coco."+base+"/api", "", nil).StatusCode; c != 401 {
		t.Errorf("api call without login: %d", c)
	}
	for _, app := range []string{"https://coco." + base, "https://" + base + "/docs"} {
		res := e.do("GET", app+"/inbox?a=1", "", page())
		gate := res.Header.Get("Location")
		if !strings.HasPrefix(gate, "https://admin."+base+"/gate?") {
			t.Fatalf("challenge: %d %q", res.StatusCode, gate)
		}
		// Not logged in: to the login page. Logged in: back with a grant.
		if loc := e.do("GET", gate, "", nil).Header.Get("Location"); !strings.HasPrefix(loc, "/?next=%2Fgate%3F") {
			t.Errorf("gate without session: %q", loc)
		}
		grant := e.do("GET", gate, "", http.Header{"Cookie": {e.session}}).Header.Get("Location")
		if c := e.do("GET", strings.Replace(grant, strings.TrimPrefix(app, "https://"), "other."+base, 1), "", nil).StatusCode; c != 403 {
			t.Errorf("grant used for another app: %d", c)
		}
		res = e.do("GET", grant, "", nil)
		eq(t, "return address", res.Header.Get("Location"), app+"/inbox?a=1")
		cookie := strings.SplitN(res.Header.Get("Set-Cookie"), ";", 2)[0]
		eq(t, "with pass", text(e.do("GET", app+"/", "", http.Header{"Cookie": {cookie}})), "secret")
		if c := e.do("GET", "https://other."+base+"/", "", http.Header{"Cookie": {cookie}}).StatusCode; c != 401 {
			t.Errorf("pass used for another app: %d", c)
		}
		// A pass is not a dashboard session.
		value := cookie[strings.Index(cookie, "=")+1:]
		if c := e.do("GET", "https://admin."+base+"/api/apps", "", http.Header{"Cookie": {"__Host-rpd_session=" + value}}).StatusCode; c != 401 {
			t.Errorf("pass used as session: %d", c)
		}
		defer func() { // runs after logout below
			if c := e.do("GET", app+"/", "", http.Header{"Cookie": {cookie}}).StatusCode; c != 401 {
				t.Errorf("pass after logout: %d", c)
			}
		}()
	}
	e.api("POST", "/logout", "")
}

func TestStreaming(t *testing.T) {
	e := newEnv(t)
	next := make(chan bool)
	up := target(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: 1\n\n")
		w.(http.Flusher).Flush()
		<-next
		io.WriteString(w, "data: 2\n\n")
	})
	e.add("coco", up.URL, nil)
	res := e.do("GET", "https://coco."+base+"/events", "", nil)
	rd := bufio.NewReader(res.Body)
	line, _ := rd.ReadString('\n') // would hang here if the proxy buffered
	eq(t, "first event", line, "data: 1\n")
	close(next)
	rest, _ := io.ReadAll(rd)
	eq(t, "rest", string(rest), "\ndata: 2\n\n")
}

// wsTarget accepts an upgrade and echoes raw bytes.
func wsTarget(t *testing.T, origin chan string) *httptest.Server {
	return target(t, func(w http.ResponseWriter, r *http.Request) {
		origin <- r.Header.Get("Origin")
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: x\r\n\r\n")
		io.Copy(c, rw)
	})
}

func (e *env) dialWS(host string) (net.Conn, *bufio.Reader, int) {
	e.t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(e.ts.URL, "http://"))
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "GET /ws HTTP/1.1\r\nHost: %s\r\nOrigin: https://%s\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: a\r\n\r\n", host, host)
	rd := bufio.NewReader(c)
	res, err := http.ReadResponse(rd, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return c, rd, res.StatusCode
}

func TestWebSocket(t *testing.T) {
	e := newEnv(t)
	origin := make(chan string, 4)
	up := wsTarget(t, origin)
	id := e.add("coco", up.URL, nil)
	e.add("nows", up.URL, map[string]any{"websocket": false})

	c, rd, code := e.dialWS("coco." + base)
	if code != 101 {
		t.Fatalf("upgrade: %d", code)
	}
	eq(t, "origin", <-origin, up.URL)
	io.WriteString(c, "ping")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(rd, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo: %q %v", buf, err)
	}
	if _, _, code := e.dialWS("nows." + base); code != 403 {
		t.Errorf("websocket turned off: %d", code)
	}

	// Turning an app off has to cut connections that are already open.
	e.api("POST", "/apps/"+id+"/enabled", `{"enabled":false}`)
	if _, err := rd.ReadByte(); err != io.EOF && (err == nil || strings.Contains(err.Error(), "timeout")) {
		t.Errorf("connection survived turning the app off: %v", err)
	}
	if c := e.do("GET", "https://coco."+base+"/", "", nil).StatusCode; c != 503 {
		t.Errorf("disabled app: %d", c)
	}
}

func TestLimits(t *testing.T) {
	e := newEnv(t)
	up := target(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			select {
			case <-time.After(5 * time.Second):
			case <-r.Context().Done():
			}
		}
		io.Copy(io.Discard, r.Body)
	})
	e.add("coco", up.URL, map[string]any{"max_body_mb": 1, "timeout_seconds": 1})
	big := bytes.Repeat([]byte("x"), 1<<20+1)
	if c := e.do("POST", "https://coco."+base+"/", string(big), nil).StatusCode; c != 413 {
		t.Errorf("known length: %d", c)
	}
	// Chunked: the size is only known while reading.
	res, err := http.DefaultTransport.RoundTrip(e.request("POST", "https://coco."+base+"/", io.MultiReader(bytes.NewReader(big)), nil))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 413 {
		t.Errorf("chunked: %d", res.StatusCode)
	}
	if c := e.do("POST", "https://coco."+base+"/", string(big[:1<<20]), nil).StatusCode; c != 200 {
		t.Errorf("at the limit: %d", c)
	}
	if c := e.do("GET", "https://coco."+base+"/slow", "", nil).StatusCode; c != 504 {
		t.Errorf("slow target: %d", c)
	}

	e.add("rate", up.URL, map[string]any{"rate_limit_rpm": 3})
	codes := ""
	for range 4 {
		codes += fmt.Sprint(e.do("GET", "https://rate."+base+"/", "", nil).StatusCode, " ")
	}
	eq(t, "rate limit", codes, "200 200 200 429 ")
}

func TestErrors(t *testing.T) {
	e := newEnv(t)
	up := target(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+r.Host+r.URL.Path, 301)
	})
	id := e.add("loop", up.URL, nil)
	res := e.do("GET", "https://loop."+base+"/a", "", nil)
	if res.StatusCode != 502 {
		t.Errorf("http to https loop: %d", res.StatusCode)
	}
	if strings.Contains(text(res), "127.0.0.1") {
		t.Error("error page names the internal host")
	}
	h := e.srv.engine.ByID(id).Health()
	if h.Status != "error" || !strings.Contains(h.LastError, "https://") {
		t.Errorf("health: %+v", h)
	}
	if c := e.do("GET", "https://nothing."+base+"/", "", nil).StatusCode; c != 404 {
		t.Errorf("unknown app: %d", c)
	}
}

func TestValidation(t *testing.T) {
	e := newEnv(t)
	e.add("coco", "https://app.coco.com/", nil)
	for _, c := range []struct {
		body string
		code int
	}{
		{`{"name":"x","target_url":"https://a.com","slug":"coco"}`, 409},
		{`{"name":"x","target_url":"https://a.com","slug":"admin"}`, 400},
		{`{"name":"x","target_url":"https://a.com","slug":"a.b"}`, 400},
		{`{"name":"x","target_url":"https://a.proxy.test","slug":"a"}`, 400},
		{`{"name":"x","target_url":"file:///etc/passwd","slug":"a"}`, 400},
		{`{"name":"x","target_url":"https://u:p@a.com","slug":"a"}`, 400},
		{`{"name":"x","target_url":"https://a.com","slug":"a","request_headers":[{"name":"A","value":"b\r\nC: d"}]}`, 400},
		{`{"name":"","target_url":"https://a.com","slug":"a"}`, 400},
		{`{"name":"x","target_url":"https://a.com","slug":"coco","mode":"path"}`, 200},
	} {
		if code, out := e.api("POST", "/apps", c.body); code != c.code {
			t.Errorf("%s: %d %v", c.body, code, out)
		}
	}
}

func TestExportImportAndLogs(t *testing.T) {
	e := newEnv(t)
	up := target(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello") })
	id := e.add("coco", up.URL, map[string]any{"rate_limit_rpm": 7000})
	e.do("GET", "https://coco."+base+"/page?token=secret", "", nil)

	res := e.do("GET", "https://admin."+base+"/api/export", "", http.Header{"Cookie": {e.session}})
	file := text(res)
	e.add("extra", up.URL, nil)

	if code, out := e.api("POST", "/import?mode=replace", file); code != 200 || out["imported"] != 1.0 {
		t.Fatalf("import: %d %v", code, out)
	}
	if p := e.srv.engine.ByID(id); p == nil || p.App.RateLimitRPM != 7000 {
		t.Error("the app lost its identity or settings")
	}
	if e.srv.engine.BySubdomain("extra") != nil {
		t.Error("replace kept an app that is not in the file")
	}
	if code, _ := e.api("POST", "/import", `{"version":1,"apps":[{"name":"ok","target_url":"https://a.com","slug":"ok"},{"name":"bad"}]}`); code != 400 {
		t.Errorf("bad import: %d", code)
	}
	if e.srv.engine.BySubdomain("ok") != nil {
		t.Error("a failed import was applied in part")
	}

	var logs []store.LogEntry
	for range 30 {
		time.Sleep(100 * time.Millisecond)
		if logs, _ = e.srv.store.Logs(id, 10); len(logs) > 0 {
			break
		}
	}
	if len(logs) != 1 || logs[0].Path != "/page" || logs[0].Status != 200 || logs[0].Bytes != 5 {
		t.Errorf("logs: %+v", logs)
	}
}

func TestCertificateCheck(t *testing.T) {
	e := newEnv(t)
	e.add("coco", "https://app.coco.com", nil)
	for host, want := range map[string]int{
		base: 200, "admin." + base: 200, "coco." + base: 200,
		"nope." + base: 404, "a.coco." + base: 404, "evil.com": 404, "coco.evil.com": 404, "coco": 404,
	} {
		rec := httptest.NewRecorder()
		e.srv.Internal().ServeHTTP(rec, httptest.NewRequest("GET", "/tls-ask?domain="+host, nil))
		if rec.Code != want {
			t.Errorf("%s: %d, want %d", host, rec.Code, want)
		}
	}
}

// A hosting platform without wildcard addresses: the dashboard has an unrelated
// host, apps use paths, and the platform names the visitor in its own header.
func TestSeparateAdminHost(t *testing.T) {
	e := newEnv(t)
	cfg := e.srv.cfg
	cfg.AdminHost, cfg.Subdomains, cfg.TrustProxy, cfg.ClientIPHeader = "dash.other.test", false, true, "X-Real-Ip"
	call := func(path, body string) int {
		h := http.Header{"Cookie": {e.session}, "Origin": {"https://dash.other.test"}}
		return e.do("POST", "https://dash.other.test/api"+path, body, h).StatusCode
	}
	got := make(chan http.Header, 1)
	up := target(t, func(w http.ResponseWriter, r *http.Request) { got <- r.Header })

	if c := call("/apps", `{"name":"a","slug":"a","target_url":"`+up.URL+`"}`); c != 400 {
		t.Errorf("subdomain app: %d", c)
	}
	if c := call("/apps", `{"name":"a","slug":"a","mode":"path","target_url":"https://dash.other.test"}`); c != 400 {
		t.Errorf("target is the dashboard: %d", c)
	}
	if c := call("/apps", `{"name":"a","slug":"a","mode":"path","require_login":false,"target_url":"`+up.URL+`"}`); c != 200 {
		t.Fatalf("path app: %d", c)
	}
	if c := e.do("GET", "https://"+base+"/a/", "", http.Header{"X-Railway-Edge": {"x"}, "X-Real-Ip": {"9.9.9.9"}}).StatusCode; c != 200 {
		t.Errorf("path app: %d", c)
	}
	if h := <-got; h.Get("X-Railway-Edge") != "" || h.Get("X-Real-Ip") != "" {
		t.Errorf("platform headers reached the target: %v", h)
	}
	req := e.request("GET", "https://"+base+"/a/", nil, http.Header{"X-Forwarded-For": {"1.1.1.1"}, "X-Real-Ip": {"9.9.9.9"}})
	eq(t, "visitor address", e.srv.clientIP(req), "9.9.9.9")

	eq(t, "health check", text(e.do("GET", "https://healthcheck.platform.test/healthz", "", nil)), "ok\n")
	if c := e.do("GET", "https://healthcheck.platform.test/", "", nil).StatusCode; c != 404 {
		t.Errorf("unknown host: %d", c)
	}
}

func TestSetupNotice(t *testing.T) {
	for path, want := range map[string]int{"/healthz": 200, "/": 503, "/api/apps": 503, "/api/login": 503} {
		rec := httptest.NewRecorder()
		SetupNotice().ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != want {
			t.Errorf("%s: %d, want %d", path, rec.Code, want)
		}
	}
	if _, err := auth.NewManager([]byte("k"), "", nil); err == nil {
		t.Error("an empty password was accepted")
	}
}
