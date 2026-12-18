package proxy

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"sort"
	"strings"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tls_client "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"

	"reverseproxy/internal/config"
	"reverseproxy/internal/model"
)

// browserTransport sends requests to the target in a way that looks like a
// normal desktop browser: a real browser TLS/HTTP2 fingerprint (uTLS) and
// browser-like header casing and ordering. Many bot protection systems
// (Cloudflare, Akamai and others) reject Go's default TLS and header
// fingerprint even when the forwarded headers look fine.
type browserTransport struct {
	cfg     *config.Config
	app     model.App
	std     *http.Transport
	clients map[string]tls_client.HttpClient
}

const (
	profileChrome  = "chrome"
	profileFirefox = "firefox"
	profileSafari  = "safari"
)

func newBrowserTransport(cfg *config.Config, a model.App) (*browserTransport, error) {
	std := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: a.InsecureTLS},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: time.Duration(a.TimeoutSeconds) * time.Second,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   32,
		ForceAttemptHTTP2:     true,
		HTTP2:                 &http.HTTP2Config{SendPingTimeout: 30 * time.Second, PingTimeout: 15 * time.Second},
		DisableCompression:    true,
	}
	bt := &browserTransport{cfg: cfg, app: a, std: std}
	if !a.BrowserFingerprint {
		return bt, nil
	}

	bt.clients = map[string]tls_client.HttpClient{}
	for name, profile := range map[string]profiles.ClientProfile{
		profileChrome:  profiles.Chrome_150,
		profileFirefox: profiles.Firefox_147,
		profileSafari:  profiles.Safari_27_2,
	} {
		idle := 90 * time.Second
		opts := []tls_client.HttpClientOption{
			tls_client.WithTimeoutSeconds(0), // the proxy's own timeout covers headers only
			tls_client.WithClientProfile(profile),
			tls_client.WithNotFollowRedirects(),
			tls_client.WithTransportOptions(&tls_client.TransportOptions{
				IdleConnTimeout:       &idle,
				ResponseHeaderTimeout: time.Duration(a.TimeoutSeconds) * time.Second,
				MaxIdleConns:          100,
				MaxIdleConnsPerHost:   32,
				DisableCompression:    true, // encodings are passed through untouched
			}),
		}
		if a.InsecureTLS {
			opts = append(opts, tls_client.WithInsecureSkipVerify())
		}
		if proxyURL := outboundProxyURL(); proxyURL != "" {
			opts = append(opts, tls_client.WithProxyUrl(proxyURL))
		}
		c, err := tls_client.NewHttpClient(tls_client.NewNoopLogger(), opts...)
		if err != nil {
			return nil, err
		}
		bt.clients[name] = c
	}
	return bt, nil
}

func (bt *browserTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// The standard transport handles protocol upgrades (WebSockets).
	if len(bt.clients) == 0 || isWebSocket(req) || strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		return bt.std.RoundTrip(req)
	}
	name := browserFamily(req.UserAgent())
	client := bt.clients[name]
	if client == nil {
		client = bt.clients[profileChrome]
	}
	freq, err := toFHTTPRequest(req, name)
	if err != nil {
		return nil, err
	}
	fres, err := client.Do(freq)
	if err != nil {
		return nil, err
	}
	return fromFHTTPResponse(fres, req), nil
}

func (bt *browserTransport) CloseIdleConnections() {
	bt.std.CloseIdleConnections()
	for _, c := range bt.clients {
		c.CloseIdleConnections()
	}
}

func browserFamily(ua string) string {
	u := strings.ToLower(ua)
	switch {
	case strings.Contains(u, "firefox/"):
		return profileFirefox
	case strings.Contains(u, "safari/") && !strings.Contains(u, "chrome/") && !strings.Contains(u, "chromium/") && !strings.Contains(u, "edg/"):
		return profileSafari
	default:
		return profileChrome
	}
}

func toFHTTPRequest(req *http.Request, family string) (*fhttp.Request, error) {
	h := make(fhttp.Header, len(req.Header)+1)
	for k, vv := range req.Header {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		h[strings.ToLower(k)] = append(h[strings.ToLower(k)], vv...)
	}
	h[fhttp.HeaderOrderKey] = headerOrder(family, h)
	freq := &fhttp.Request{
		Method:           req.Method,
		URL:              req.URL,
		Proto:            req.Proto,
		ProtoMajor:       req.ProtoMajor,
		ProtoMinor:       req.ProtoMinor,
		Header:           h,
		Body:             req.Body,
		GetBody:          req.GetBody,
		ContentLength:    req.ContentLength,
		TransferEncoding: append([]string(nil), req.TransferEncoding...),
		Host:             req.Host,
		Close:            req.Close,
	}
	return freq.WithContext(req.Context()), nil
}

func fromFHTTPResponse(fres *fhttp.Response, req *http.Request) *http.Response {
	h := make(http.Header, len(fres.Header))
	for k, vv := range fres.Header {
		if k == fhttp.HeaderOrderKey || k == fhttp.PHeaderOrderKey {
			continue
		}
		ck := textproto.CanonicalMIMEHeaderKey(k)
		h[ck] = append(h[ck], vv...)
	}
	res := &http.Response{
		Status:           fres.Status,
		StatusCode:       fres.StatusCode,
		Proto:            fres.Proto,
		ProtoMajor:       fres.ProtoMajor,
		ProtoMinor:       fres.ProtoMinor,
		Header:           h,
		Body:             fres.Body,
		ContentLength:    fres.ContentLength,
		TransferEncoding: append([]string(nil), fres.TransferEncoding...),
		Close:            fres.Close,
		Uncompressed:     fres.Uncompressed,
		Request:          req,
	}
	if fres.Trailer != nil {
		res.Trailer = make(http.Header, len(fres.Trailer))
		for k, vv := range fres.Trailer {
			res.Trailer[textproto.CanonicalMIMEHeaderKey(k)] = append([]string(nil), vv...)
		}
	}
	return res
}

// Header orders below mirror the wire order a real browser uses. Anything not
// listed follows in alphabetical order, so the request never has Go's random
// map iteration order.
var (
	chromeNavigateOrder = []string{
		"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-ch-ua-arch",
		"sec-ch-ua-bitness", "sec-ch-ua-full-version", "sec-ch-ua-full-version-list",
		"sec-ch-ua-model", "sec-ch-ua-platform-version", "upgrade-insecure-requests",
		"user-agent", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-user",
		"sec-fetch-dest", "cache-control", "pragma", "referer", "accept-encoding",
		"accept-language", "cookie", "priority", "origin", "content-type",
		"content-length", "authorization", "x-requested-with",
	}
	chromeFetchOrder = []string{
		"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-ch-ua-arch",
		"sec-ch-ua-bitness", "sec-ch-ua-full-version", "sec-ch-ua-full-version-list",
		"sec-ch-ua-model", "sec-ch-ua-platform-version", "upgrade-insecure-requests",
		"origin", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest",
		"referer", "user-agent", "accept", "accept-encoding", "accept-language", "cookie",
		"priority", "content-type", "content-length", "authorization", "x-requested-with",
	}
	firefoxOrder = []string{
		"host", "user-agent", "accept", "accept-language", "accept-encoding", "origin",
		"referer", "cookie", "upgrade-insecure-requests", "sec-fetch-dest", "sec-fetch-mode",
		"sec-fetch-site", "sec-fetch-user", "content-type", "content-length", "authorization",
		"x-requested-with", "cache-control", "pragma", "priority",
	}
	safariOrder = []string{
		"accept", "origin", "referer", "accept-language", "accept-encoding", "user-agent",
		"content-type", "content-length", "cookie", "upgrade-insecure-requests",
		"sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user",
		"authorization", "x-requested-with", "cache-control", "pragma", "priority",
	}
)

func headerOrder(family string, h fhttp.Header) []string {
	var priority []string
	switch family {
	case profileFirefox:
		priority = firefoxOrder
	case profileSafari:
		priority = safariOrder
	default:
		mode := firstHeader(h, "sec-fetch-mode")
		if mode == "navigate" || (mode == "" && strings.Contains(firstHeader(h, "accept"), "text/html")) {
			priority = chromeNavigateOrder
		} else {
			priority = chromeFetchOrder
		}
	}
	seen := make(map[string]bool, len(priority)+len(h))
	order := make([]string, 0, len(h))
	for _, n := range priority {
		if _, ok := h[n]; ok && !seen[n] {
			seen[n] = true
			order = append(order, n)
		}
	}
	var rest []string
	for n := range h {
		if !seen[n] {
			rest = append(rest, n)
		}
	}
	sort.Strings(rest)
	return append(order, rest...)
}

func firstHeader(h fhttp.Header, name string) string {
	if v := h[name]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func outboundProxyURL() string {
	for _, key := range []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}
	return ""
}

const healthUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"

// setHealthHeaders makes the periodic health check look like a regular browser
// navigation instead of a monitoring bot.
func setHealthHeaders(req *http.Request) {
	h := req.Header
	h.Set("User-Agent", healthUserAgent)
	h.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8")
	h.Set("Accept-Language", "en-US,en;q=0.9")
	h.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	h.Set("Sec-CH-UA", `"Google Chrome";v="150", "Chromium";v="150", "Not_A Brand";v="24"`)
	h.Set("Sec-CH-UA-Mobile", "?0")
	h.Set("Sec-CH-UA-Platform", `"Windows"`)
	h.Set("Sec-Fetch-Dest", "document")
	h.Set("Sec-Fetch-Mode", "navigate")
	h.Set("Sec-Fetch-Site", "none")
	h.Set("Sec-Fetch-User", "?1")
	h.Set("Upgrade-Insecure-Requests", "1")
	h.Set("X-RPD-Health-Check", "1")
}
