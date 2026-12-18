package proxy

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const stealthHostPattern = `(?:[a-z0-9-]+\.)*(?:anthropic\.com|claude\.ai|claudeusercontent\.com|hcaptcha\.com)`

var (
	stealthHostRe           = regexp.MustCompile(`(?i)(?:https?:)?(?:\\?/){2}(` + stealthHostPattern + `)(?::\d+)?`)
	stealthDoubleQuotedHost = regexp.MustCompile(`(?i)"` + stealthHostPattern + `"`)
	stealthSingleQuotedHost = regexp.MustCompile(`(?i)'` + stealthHostPattern + `'`)
	stealthWordRe           = regexp.MustCompile(`(?i)(claude|anthropic)`)
)

func (p *AppProxy) stealthAssetHostsEnabled() bool {
	return p.App.Stealth
}

func (p *AppProxy) isStealthAssetHost(host string) bool {
	if !p.stealthAssetHostsEnabled() || host == "" || len(host) > 253 {
		return false
	}
	host = strings.ToLower(host)
	if strings.Contains(host, "..") || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	for _, r := range host {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
			return false
		}
	}
	for _, suffix := range []string{"anthropic.com", "claude.ai", "claudeusercontent.com", "hcaptcha.com"} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

func (p *AppProxy) extPrefix() string { return p.prefix + "/__rpd/ext/" }

// rewriteStealthURLs sends Claude/Anthropic/CDN and hCaptcha URLs back through
// the public proxy address so the PC never resolves those domains directly.
func (p *AppProxy) rewriteStealthURLs(doc []byte) []byte {
	if !p.App.Stealth || !p.stealthAssetHostsEnabled() {
		return doc
	}
	targetHost := strings.ToLower(p.target.Hostname())
	doc = stealthHostRe.ReplaceAllFunc(doc, func(m []byte) []byte {
		sm := stealthHostRe.FindSubmatch(m)
		if len(sm) < 2 {
			return m
		}
		host := strings.ToLower(string(sm[1]))
		if host == targetHost {
			return []byte(p.publicURL)
		}
		return []byte(p.publicURL + "/__rpd/ext/" + host)
	})
	doc = stealthDoubleQuotedHost.ReplaceAllFunc(doc, func(m []byte) []byte {
		host := strings.ToLower(string(m[1 : len(m)-1]))
		return []byte(`"` + p.bareAuthorityForHost(host) + `"`)
	})
	doc = stealthSingleQuotedHost.ReplaceAllFunc(doc, func(m []byte) []byte {
		host := strings.ToLower(string(m[1 : len(m)-1]))
		return []byte(`'` + p.bareAuthorityForHost(host) + `'`)
	})
	return doc
}

// bareAuthorityForHost is the schemeless form scripts expect in config values
// like cdnHost, because they build the URL themselves as "https://" + host.
func (p *AppProxy) bareAuthorityForHost(host string) string {
	_, rest, _ := strings.Cut(p.publicURL, "://")
	if host == strings.ToLower(p.target.Hostname()) {
		return rest
	}
	return rest + "/__rpd/ext/" + host
}

func (p *AppProxy) stripStealthResponseHeaders(h http.Header) {
	if !p.App.Stealth {
		return
	}
	for name := range h {
		lower := strings.ToLower(name)
		if lower == "server" || lower == "via" || lower == "report-to" || lower == "nel" ||
			lower == "server-timing" || strings.HasPrefix(lower, "x-ion-") ||
			strings.HasPrefix(lower, "cf-") || strings.HasPrefix(lower, "x-anthropic-") ||
			strings.HasPrefix(lower, "anthropic-") || strings.HasPrefix(lower, "x-goog-") ||
			strings.HasPrefix(lower, "x-guploader-") {
			h.Del(name)
		}
	}
}

func (p *AppProxy) rewriteContentDisposition(v string) string {
	if !p.App.Stealth || v == "" {
		return v
	}
	repl := p.App.Slug
	if repl == "" {
		repl = "file"
	}
	return stealthWordRe.ReplaceAllString(v, repl)
}

func isRewritableTextType(ct string) bool {
	ct = strings.ToLower(ct)
	return strings.Contains(ct, "text/") || strings.Contains(ct, "javascript") ||
		strings.Contains(ct, "json") || strings.Contains(ct, "xml") || strings.Contains(ct, "svg")
}

// serveExternal proxies an asset from a stealth host through the public host.
// The browser only ever talks to our own domain.
func (p *AppProxy) serveExternal(w http.ResponseWriter, r *http.Request, diag *diagInfo) {
	rest := strings.TrimPrefix(r.URL.EscapedPath(), p.extPrefix())
	host, tail, _ := strings.Cut(rest, "/")
	host = strings.ToLower(host)
	if !p.isStealthAssetHost(host) {
		ErrorPage(w, r, http.StatusNotFound, "No asset at this address", "Check the address.")
		return
	}
	u := &url.URL{Scheme: "https", Host: host, RawQuery: r.URL.RawQuery, ForceQuery: r.URL.ForceQuery}
	setEscapedPath(u, "/"+tail)
	out, err := http.NewRequestWithContext(r.Context(), r.Method, u.String(), r.Body)
	if err != nil {
		if diag != nil {
			diag.upstreamErr = err.Error()
		}
		ErrorPage(w, r, http.StatusBadGateway, "The asset could not be reached", "The proxy is running, but the asset host did not answer.")
		return
	}
	out.URL, out.Host = u, host
	out.Header = r.Header.Clone()
	out.Header.Del("Host")
	stripOwnCookies(out.Header)
	if p.App.Stealth {
		decodeStealthCookies(out.Header)
	}
	if out.Header.Get("Origin") == p.publicOrigin {
		out.Header.Set("Origin", p.targetOrigin)
	}
	if ref := out.Header.Get("Referer"); ref != "" {
		if mapped := p.targetReferer(ref); mapped != "" {
			out.Header.Set("Referer", mapped)
		} else {
			out.Header.Del("Referer")
		}
	}

	res, err := p.transport.RoundTrip(out)
	if err != nil {
		if diag != nil {
			diag.upstreamErr = err.Error()
		}
		ErrorPage(w, r, http.StatusBadGateway, "The asset could not be reached", "The proxy is running, but the asset host did not answer.")
		return
	}
	defer res.Body.Close()
	if diag != nil {
		diag.upstreamStatus = res.StatusCode
		diag.respHeader = res.Header.Clone()
	}

	ct := res.Header.Get("Content-Type")
	var rewritten []byte
	if p.App.Stealth && res.StatusCode >= 200 && res.StatusCode < 300 && isRewritableTextType(ct) {
		if raw, err := io.ReadAll(res.Body); err == nil {
			decoded := raw
			if enc := strings.ToLower(strings.TrimSpace(res.Header.Get("Content-Encoding"))); enc != "" && enc != "identity" && supportedEncoding(enc) {
				if rdr, closers, err := decodeContent(bytes.NewReader(raw), enc); err == nil {
					if b, err := io.ReadAll(rdr); err == nil {
						decoded = b
					}
					closeAll(closers)
				}
			}
			decoded = p.urls.replace(decoded)
			decoded = p.rewriteStealthURLs(decoded)
			rewritten = decoded
		}
	}

	h := w.Header()
	for k, vv := range res.Header {
		switch strings.ToLower(k) {
		case "connection", "transfer-encoding", "keep-alive", "content-length":
			continue
		}
		for _, v := range vv {
			h.Add(k, v)
		}
	}
	if rewritten != nil {
		h.Del("Content-Encoding")
		h.Set("Content-Length", strconv.Itoa(len(rewritten)))
	} else if res.ContentLength >= 0 {
		h.Set("Content-Length", strconv.FormatInt(res.ContentLength, 10))
	}
	if p.App.Stealth {
		if acao := h.Get("Access-Control-Allow-Origin"); acao == p.targetOrigin || acao == "https://"+host {
			h.Set("Access-Control-Allow-Origin", p.publicOrigin)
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
		p.stripStealthResponseHeaders(h)
	}
	w.WriteHeader(res.StatusCode)
	if r.Method == http.MethodHead {
		return
	}
	if rewritten != nil {
		_, _ = w.Write(rewritten)
		return
	}
	_, _ = io.Copy(w, res.Body)
}
