package proxy

import (
	"encoding/base64"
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

const stealthCookiePrefix = "s_"

// Telling cookie names are replaced with a reversible base64 form so the
// browser profile still works but does not show words like anthropic/claude.
func stealthCookieName(name string) string {
	return stealthCookiePrefix + base64.RawURLEncoding.EncodeToString([]byte(name))
}

func decodeStealthCookieName(name string) (string, bool) {
	if !strings.HasPrefix(name, stealthCookiePrefix) {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(name, stealthCookiePrefix))
	if err != nil || len(raw) == 0 {
		return "", false
	}
	s := string(raw)
	for _, r := range s {
		if r <= 0x20 || r >= 0x7f || strings.ContainsRune("()<>@,;:\\\"/[]?={}", r) {
			return "", false
		}
	}
	return s, true
}

func shouldRenameCookie(name string) bool {
	lower := strings.ToLower(name)
	if strings.Contains(lower, "anthropic") || strings.Contains(lower, "claude") {
		return true
	}
	for _, prefix := range []string{"__host-ant", "ant_", "ant-", "ion-", "ion_"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func decodeStealthCookies(h http.Header) {
	lines := h["Cookie"]
	if len(lines) == 0 {
		return
	}
	changed := false
	for i, line := range lines {
		var parts []string
		for _, c := range strings.Split(line, ";") {
			c = strings.TrimSpace(c)
			if c == "" {
				continue
			}
			name, val, ok := strings.Cut(c, "=")
			if ok {
				if orig, good := decodeStealthCookieName(strings.TrimSpace(name)); good {
					name, changed = orig, true
				}
				parts = append(parts, name+"="+val)
			} else {
				parts = append(parts, c)
			}
		}
		lines[i] = strings.Join(parts, "; ")
	}
	if changed {
		h["Cookie"] = lines
	}
}

// publicCookie adapts a Set-Cookie value to the public host. It edits single
// attributes rather than parsing and re-printing, so unusual values survive.
func (p *AppProxy) publicCookie(v string) (string, bool) {
	parts := strings.Split(v, ";")
	name, value, hasValue := strings.Cut(parts[0], "=")
	name = strings.TrimSpace(name)
	if isOwnCookie(name) {
		return "", false
	}
	if p.App.Stealth && shouldRenameCookie(name) {
		name = stealthCookieName(name)
		if hasValue {
			parts[0] = name + "=" + value
		} else {
			parts[0] = name
		}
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
