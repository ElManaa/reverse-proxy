package proxy

import (
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// diagInfo collects what actually went over the wire for one proxied request.
// It is turned into a readable note and structured log line so a blocked
// request can be diagnosed without guessing.
type diagInfo struct {
	reqHost        string
	reqURL         string
	reqHeader      http.Header
	upstreamStatus int
	respHeader     http.Header
	snippet        string
	upstreamErr    string
}

func headersForLog(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		vals := h[k]
		parts := make([]string, 0, len(vals))
		for _, v := range vals {
			parts = append(parts, headerValueForLog(k, v))
		}
		out[k] = strings.Join(parts, " | ")
	}
	return out
}

func headerValueForLog(name, value string) string {
	switch {
	case strings.EqualFold(name, "Authorization"):
		return "[redacted]"
	case strings.EqualFold(name, "Cookie"):
		var names []string
		for _, part := range strings.Split(value, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			n, _, _ := strings.Cut(part, "=")
			names = append(names, strings.TrimSpace(n))
		}
		return strings.Join(names, "; ")
	default:
		return truncate(value, 500)
	}
}

func sourceHeader(h http.Header, name string) string {
	if h == nil {
		return ""
	}
	return truncate(h.Get(name), 300)
}

// describeFailure translates the upstream answer into a short explanation a
// person can act on. It is empty for normal responses.
func describeFailure(d *diagInfo) string {
	if d == nil {
		return ""
	}
	if d.upstreamStatus == 0 {
		if d.upstreamErr != "" {
			return truncate("upstream error: "+d.upstreamErr, 300)
		}
		return ""
	}
	if d.upstreamStatus < 400 {
		return ""
	}
	server := d.respHeader.Get("Server")
	cfm := d.respHeader.Get("Cf-Mitigated")
	body := strings.ToLower(d.snippet)
	reason := ""
	switch {
	case d.upstreamStatus == 403 && (strings.EqualFold(cfm, "challenge") ||
		strings.Contains(body, "just a moment") || strings.Contains(body, "challenge-platform") ||
		strings.Contains(body, "cf_chl_opt")):
		reason = "bot challenge (Cloudflare)"
	case d.upstreamStatus == 403 && strings.Contains(strings.ToLower(server), "cloudflare"):
		reason = "blocked by Cloudflare (403)"
	case d.upstreamStatus == 429:
		reason = "rate limited (429)"
	default:
		reason = "target answered " + strconv.Itoa(d.upstreamStatus)
	}
	var details []string
	if cfm != "" {
		details = append(details, "cf-mitigated="+cfm)
	}
	if server != "" {
		details = append(details, "server="+server)
	}
	if ray := d.respHeader.Get("Cf-Ray"); ray != "" {
		details = append(details, "cf-ray="+ray)
	}
	if len(details) > 0 {
		reason += " [" + strings.Join(details, ", ") + "]"
	}
	return truncate(reason, 300)
}

func sanitizeSnippet(s string, max int) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Join(strings.Fields(s), " ")
	return truncate(s, max)
}

// logRequest writes one structured line for every proxied interaction. Normal
// requests stay compact; failures also include the full request and response
// headers plus a body snippet so blocked requests can be diagnosed.
func (p *AppProxy) logRequest(r *http.Request, clientIP string, rec *recorder, d *diagInfo, note string, duration int64) {
	attrs := []any{
		"app", p.App.Slug, "id", p.App.ID, "ip", clientIP,
		"method", r.Method, "host", r.Host, "path", truncate(r.URL.Path, 512),
		"status", rec.status, "bytes", rec.bytes, "duration_ms", duration,
	}
	if r.URL.RawQuery != "" {
		attrs = append(attrs, "query", truncate(r.URL.RawQuery, 400))
	}
	if d != nil {
		if d.reqURL != "" {
			attrs = append(attrs, "upstream_url", d.reqURL)
		}
		if d.upstreamStatus != 0 {
			attrs = append(attrs, "upstream_status", d.upstreamStatus)
		}
		if d.upstreamErr != "" {
			attrs = append(attrs, "upstream_error", d.upstreamErr)
		}
		if d.reqHeader != nil {
			attrs = append(attrs,
				"user_agent", sourceHeader(d.reqHeader, "User-Agent"),
				"accept_encoding", sourceHeader(d.reqHeader, "Accept-Encoding"),
				"origin", sourceHeader(d.reqHeader, "Origin"),
				"referer", sourceHeader(d.reqHeader, "Referer"),
				"cookies", headerValueForLog("Cookie", strings.Join(d.reqHeader.Values("Cookie"), "; ")),
			)
		}
		if d.respHeader != nil {
			attrs = append(attrs,
				"server", sourceHeader(d.respHeader, "Server"),
				"cf_mitigated", sourceHeader(d.respHeader, "Cf-Mitigated"),
				"cf_ray", sourceHeader(d.respHeader, "Cf-Ray"),
				"content_type", sourceHeader(d.respHeader, "Content-Type"),
				"location", sourceHeader(d.respHeader, "Location"),
			)
		}
		if d.snippet != "" {
			attrs = append(attrs, "body_snippet", d.snippet)
		}
	}
	if note != "" {
		attrs = append(attrs, "reason", note)
	}
	failed := rec.status >= 400 || (d != nil && (d.upstreamStatus >= 400 || d.upstreamErr != ""))
	if !failed {
		slog.Info("proxy request", attrs...)
		return
	}
	if d != nil {
		attrs = append(attrs,
			"request_headers", headersForLog(d.reqHeader),
			"response_headers", headersForLog(d.respHeader),
		)
	}
	slog.Warn("proxy request", attrs...)
}
