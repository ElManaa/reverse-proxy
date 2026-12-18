// Package model defines a proxied app and validates its settings.
package model

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"

	"reverseproxy/internal/config"
)

const (
	ModeSubdomain = "subdomain"
	ModePath      = "path"

	FilterOff   = "off"
	FilterAllow = "allow" // only the listed headers pass
	FilterBlock = "block" // the listed headers are removed
)

type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type HeaderFilter struct {
	Mode  string   `json:"mode"`
	Names []string `json:"names"`
}

type App struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	TargetURL string `json:"target_url"`
	Mode      string `json:"mode"`
	Slug      string `json:"slug"`       // subdomain label or first path segment
	PageTitle string `json:"page_title"` // replaces the browser tab/history title when set
	Enabled   bool   `json:"enabled"`

	RequireLogin       bool `json:"require_login"`       // visitors need a dashboard session
	StripPrefix        bool `json:"strip_prefix"`        // path mode only
	WebSocket          bool `json:"websocket"`           //
	RewriteCookies     bool `json:"rewrite_cookies"`     // fix cookie Domain/Path/Secure
	RewriteBody        bool `json:"rewrite_body"`        // fix target URLs inside HTML/CSS/JS
	ForwardHeaders     bool `json:"forward_headers"`     // send X-Forwarded-*
	InsecureTLS        bool `json:"insecure_tls"`        // accept self-signed target certificates
	BrowserFingerprint bool `json:"browser_fingerprint"` // look like a real browser to bot protection
	HideFavicon        bool `json:"hide_favicon"`        // serve a generic favicon instead of the app's icon
	Stealth            bool `json:"stealth"`             // hide target traces from browser history, cookies and assets
	AccessLog          bool `json:"access_log"`

	RequestHeaders []Header     `json:"request_headers"`
	RequestFilter  HeaderFilter `json:"request_filter"`
	ResponseFilter HeaderFilter `json:"response_filter"`

	TimeoutSeconds int `json:"timeout_seconds"` // wait for response headers
	MaxBodyMB      int `json:"max_body_mb"`     // 0 = unlimited
	RateLimitRPM   int `json:"rate_limit_rpm"`  // per client IP, 0 = off

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Decode reads JSON on top of the defaults, so omitted fields get sane values.
func Decode(data []byte) (App, error) {
	a := App{
		Mode: ModeSubdomain, Enabled: true, RequireLogin: true, StripPrefix: true,
		WebSocket: true, RewriteCookies: true, RewriteBody: true, BrowserFingerprint: true, HideFavicon: true, Stealth: true, AccessLog: true,
		RequestFilter:  HeaderFilter{Mode: FilterOff},
		ResponseFilter: HeaderFilter{Mode: FilterOff},
		TimeoutSeconds: 60, MaxBodyMB: 100,
	}
	if err := json.Unmarshal(data, &a); err != nil {
		return a, fmt.Errorf("invalid app JSON: %w", err)
	}
	return a, nil
}

func NewID() string { return strings.ToLower(rand.Text()[:16]) }

var slugRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Headers that belong to the connection, not to the request.
var hopHeaders = map[string]bool{
	"connection": true, "content-length": true, "transfer-encoding": true, "upgrade": true,
	"te": true, "trailer": true, "keep-alive": true, "proxy-connection": true,
}

// Normalize cleans the settings up and reports the first problem, worded for
// the person filling in the form.
func (a *App) Normalize(cfg *config.Config) error {
	a.Name = strings.TrimSpace(a.Name)
	if a.Name == "" || len(a.Name) > 100 {
		return errors.New("Enter a name of up to 100 characters.")
	}
	a.PageTitle = strings.TrimSpace(a.PageTitle)
	if n := len([]rune(a.PageTitle)); n > 150 {
		return errors.New("The page title can be up to 150 characters.")
	}
	if strings.ContainsAny(a.PageTitle, "\r\n") {
		return errors.New("The page title must be one line.")
	}

	u, err := url.Parse(strings.TrimSpace(a.TargetURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return errors.New("Enter a full target URL, such as https://app.example.com.")
	}
	if u.User != nil {
		return errors.New("Remove the username and password from the target URL. Use an Authorization header instead.")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("Remove the ? or # part from the target URL.")
	}
	u.Host = strings.ToLower(u.Host)
	if p := u.Port(); (u.Scheme == "https" && p == "443") || (u.Scheme == "http" && p == "80") {
		u.Host = strings.TrimSuffix(u.Host, ":"+p)
	}
	if h := u.Hostname(); cfg.BaseDomain != "localhost" && cfg.OwnHost(h) {
		return errors.New("The target cannot be on the proxy's own domain. That would loop.")
	}
	a.TargetURL = u.Scheme + "://" + u.Host + strings.TrimRight(u.EscapedPath(), "/")

	a.Slug = strings.ToLower(strings.Trim(strings.TrimSpace(a.Slug), "/"))
	if !slugRe.MatchString(a.Slug) {
		return errors.New("The public address can use letters, numbers and dashes, up to 63 characters.")
	}
	switch a.Mode {
	case ModeSubdomain:
		if !cfg.Subdomains {
			return errors.New("Subdomains are turned off on this server. Choose path mode.")
		}
		if a.Slug == cfg.AdminSub {
			return fmt.Errorf("The subdomain %q is used by this dashboard. Choose another one.", a.Slug)
		}
	case ModePath:
	default:
		return errors.New("Choose subdomain or path mode.")
	}

	headers := []Header{}
	for _, h := range a.RequestHeaders {
		h.Name, h.Value = strings.TrimSpace(h.Name), strings.TrimSpace(h.Value)
		if h.Name == "" && h.Value == "" {
			continue
		}
		if !httpguts.ValidHeaderFieldName(h.Name) || !httpguts.ValidHeaderFieldValue(h.Value) {
			return fmt.Errorf("The custom header %q is not valid.", h.Name)
		}
		if hopHeaders[strings.ToLower(h.Name)] {
			return fmt.Errorf("The header %q is managed by the proxy and cannot be set.", h.Name)
		}
		headers = append(headers, h)
	}
	a.RequestHeaders = headers

	for _, f := range []*HeaderFilter{&a.RequestFilter, &a.ResponseFilter} {
		if f.Mode == "" {
			f.Mode = FilterOff
		}
		if f.Mode != FilterOff && f.Mode != FilterAllow && f.Mode != FilterBlock {
			return errors.New("A header filter must be off, allow or block.")
		}
		names := []string{}
		for _, n := range f.Names {
			if n = strings.TrimSpace(n); n == "" {
				continue
			}
			if !httpguts.ValidHeaderFieldName(n) {
				return fmt.Errorf("%q is not a valid header name.", n)
			}
			names = append(names, n)
		}
		f.Names = names
	}

	if a.TimeoutSeconds < 1 || a.TimeoutSeconds > 3600 {
		return errors.New("The timeout must be between 1 and 3600 seconds.")
	}
	if a.MaxBodyMB < 0 || a.MaxBodyMB > 1<<20 {
		return errors.New("The upload limit must be 0 (no limit) or a number of megabytes.")
	}
	if a.RateLimitRPM < 0 || a.RateLimitRPM > 1_000_000 {
		return errors.New("The rate limit must be 0 (off) or a number of requests per minute.")
	}
	return nil
}

// PublicOrigin is scheme://host[:port] without a path.
func (a *App) PublicOrigin(cfg *config.Config) string {
	if a.Mode == ModePath {
		return cfg.Origin(cfg.BaseDomain)
	}
	return cfg.Origin(a.Slug + "." + cfg.BaseDomain)
}

// Prefix is "/slug" in path mode and "" in subdomain mode.
func (a *App) Prefix() string {
	if a.Mode == ModePath {
		return "/" + a.Slug
	}
	return ""
}

// PublicURL is the address visitors use, without a trailing slash.
func (a *App) PublicURL(cfg *config.Config) string { return a.PublicOrigin(cfg) + a.Prefix() }
