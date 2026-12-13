package proxy

import (
	"net/http"
	"net/textproto"
	"strings"

	"reverseproxy/internal/model"
)

// Headers an allow-list never removes, because the message is unreadable
// without them.
var (
	requestEssentials  = []string{"Content-Type", "Content-Length", "Content-Encoding", "Connection", "Upgrade"}
	responseEssentials = []string{"Content-Type", "Content-Length", "Content-Encoding", "Content-Range", "Transfer-Encoding", "Trailer", "Location", "Connection", "Upgrade"}
)

func applyFilter(h http.Header, f model.HeaderFilter, essentials []string) {
	switch f.Mode {
	case model.FilterBlock:
		for _, n := range f.Names {
			h.Del(n)
		}
	case model.FilterAllow:
		keep := map[string]bool{}
		for _, list := range [][]string{f.Names, essentials} {
			for _, n := range list {
				keep[textproto.CanonicalMIMEHeaderKey(n)] = true
			}
		}
		for n := range h {
			if !keep[n] && !strings.HasPrefix(n, "Sec-Websocket-") {
				delete(h, n)
			}
		}
	}
}

func isOwnCookie(name string) bool {
	return strings.HasPrefix(strings.TrimPrefix(name, "__Host-"), CookiePrefix)
}

// stripOwnCookies removes the proxy's cookies and leaves the rest byte for byte.
func stripOwnCookies(h http.Header) {
	var kept []string
	for _, line := range h["Cookie"] {
		for _, c := range strings.Split(line, ";") {
			c = strings.TrimSpace(c)
			name, _, _ := strings.Cut(c, "=")
			if c != "" && !isOwnCookie(strings.TrimSpace(name)) {
				kept = append(kept, c)
			}
		}
	}
	if len(kept) == 0 {
		h.Del("Cookie")
	} else {
		h["Cookie"] = []string{strings.Join(kept, "; ")}
	}
}

// publicCookie adapts a Set-Cookie value to the public host. It edits single
// attributes rather than parsing and re-printing, so unusual values survive.
func (p *AppProxy) publicCookie(v string) (string, bool) {
	parts := strings.Split(v, ";")
	name, _, _ := strings.Cut(parts[0], "=")
	name = strings.TrimSpace(name)
	if isOwnCookie(name) {
		return "", false
	}
	if !p.App.RewriteCookies {
		return v, true
	}
	hostPrefix := strings.HasPrefix(name, "__Host-")
	needsSecure := hostPrefix || strings.HasPrefix(name, "__Secure-")
	dropSecure := !p.cfg.Secure() && !needsSecure

	out := []string{parts[0]}
	for _, attr := range parts[1:] {
		key, val, _ := strings.Cut(attr, "=")
		key, val = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(val)
		switch {
		case key == "domain":
			continue // without Domain the cookie belongs to the public host
		case key == "path" && !hostPrefix: // __Host- cookies must keep Path=/
			attr = " Path=" + p.cookiePath(val)
		case dropSecure && (key == "secure" || key == "partitioned"):
			continue
		case dropSecure && key == "samesite" && strings.EqualFold(val, "none"):
			attr = " SameSite=Lax" // None is only valid together with Secure
		}
		out = append(out, attr)
	}
	return strings.Join(out, ";"), true
}

func (p *AppProxy) cookiePath(path string) string {
	if !strings.HasPrefix(path, "/") {
		path = "/"
	}
	pub, ok := p.publicPath(path)
	if !ok {
		pub = p.prefix + "/" // set above the target's base path: cover the whole app
	}
	if p.prefix == "" {
		return pub
	}
	if pub = strings.TrimRight(pub, "/"); pub != p.prefix && !strings.HasPrefix(pub, p.prefix+"/") {
		return p.prefix // never let one path app write cookies for another
	}
	return pub
}

// publicCSP replaces the target's host with the public one in a policy.
func (p *AppProxy) publicCSP(policy string) string {
	publicHost := strings.TrimPrefix(p.publicOrigin, p.cfg.PublicScheme+"://")
	var out []string
	for _, d := range strings.Split(policy, ";") {
		words := strings.Fields(d)
		if len(words) == 0 {
			continue
		}
		if !p.cfg.Secure() && strings.EqualFold(words[0], "upgrade-insecure-requests") {
			continue // would break every file when the proxy runs on plain http
		}
		for i, w := range words[1:] {
			scheme, rest, ok := strings.Cut(w, "://")
			if !ok {
				scheme, rest = "", w
			}
			host, _, _ := strings.Cut(rest, "/")
			if !strings.EqualFold(strings.TrimSuffix(host, ":443"), p.target.Host) {
				continue
			}
			switch strings.ToLower(scheme) {
			case "":
				words[i+1] = publicHost
			case "ws", "wss":
				words[i+1] = strings.Replace(p.cfg.PublicScheme, "http", "ws", 1) + "://" + publicHost
			default:
				words[i+1] = p.publicOrigin
			}
		}
		out = append(out, strings.Join(words, " "))
	}
	return strings.Join(out, "; ")
}
