package proxy

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/url"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/klauspost/compress/zstd"

	"reverseproxy/internal/model"
)

func TestDecodeContent(t *testing.T) {
	want := []byte("<!doctype html><title>ok</title>")
	encoders := map[string]func(io.Writer) io.WriteCloser{
		"gzip": func(w io.Writer) io.WriteCloser { return gzip.NewWriter(w) },
		"br":   func(w io.Writer) io.WriteCloser { return brotli.NewWriter(w) },
		"zstd": func(w io.Writer) io.WriteCloser {
			z, _ := zstd.NewWriter(w)
			return z
		},
	}
	for name, newWriter := range encoders {
		var buf bytes.Buffer
		w := newWriter(&buf)
		if _, err := w.Write(want); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		r, closers, err := decodeContent(&buf, name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := io.ReadAll(r)
		closeAll(closers)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if string(got) != string(want) {
			t.Errorf("%s: got %q", name, got)
		}
	}
	if supportedEncoding("compress") {
		t.Error("unknown encoding reported as supported")
	}
}

func TestStealthURLRewriting(t *testing.T) {
	u, _ := url.Parse("https://claude.ai")
	p := &AppProxy{
		App:    model.App{Stealth: true, Slug: "portal"},
		target: u, publicURL: "https://tools.example.com/portal", publicOrigin: "https://tools.example.com",
	}
	in := `<script src="https://assets-proxy.anthropic.com/x.js"></script>` +
		`<a href="https://claude.ai/foo">x</a>` +
		`<img src="https://abc123.w.hcaptcha.com/i.png">`
	want := `<script src="https://tools.example.com/portal/__rpd/ext/assets-proxy.anthropic.com/x.js"></script>` +
		`<a href="https://tools.example.com/portal/foo">x</a>` +
		`<img src="https://tools.example.com/portal/__rpd/ext/abc123.w.hcaptcha.com/i.png">`
	if got := string(p.rewriteStealthURLs([]byte(in))); got != want {
		t.Errorf("stealth URLs:\n got %s\nwant %s", got, want)
	}
	for host, ok := range map[string]bool{
		"assets-proxy.anthropic.com": true, "abc.w.hcaptcha.com": true, "s-cdn.anthropic.com": true,
		"evil.com": false, "anthro pic.com": false, "evilclaude.ai": false,
	} {
		if got := p.isStealthAssetHost(host); got != ok {
			t.Errorf("isStealthAssetHost(%q) = %v", host, got)
		}
	}
	if got, ok := decodeStealthCookieName(stealthCookieName("__Host-ant_t2")); !ok || got != "__Host-ant_t2" {
		t.Errorf("cookie name roundtrip: %q %v", got, ok)
	}
	if shouldRenameCookie("activitySessionId") || !shouldRenameCookie("anthropic-device-id") {
		t.Error("cookie rename selection is wrong")
	}
}

func TestHeaderOrderFollowsBrowser(t *testing.T) {
	h := fhttp.Header{
		"user-agent":                {"Mozilla/5.0"},
		"accept":                    {"text/html"},
		"accept-encoding":           {"gzip, br"},
		"accept-language":           {"en-US"},
		"upgrade-insecure-requests": {"1"},
		"sec-ch-ua":                 {`"Chromium";v="150"`},
		"sec-ch-ua-mobile":          {"?0"},
		"sec-ch-ua-platform":        {`"Windows"`},
		"sec-fetch-site":            {"none"},
		"sec-fetch-mode":            {"navigate"},
		"sec-fetch-user":            {"?1"},
		"sec-fetch-dest":            {"document"},
	}
	order := strings.Join(headerOrder(profileChrome, h), ",")
	want := "sec-ch-ua,sec-ch-ua-mobile,sec-ch-ua-platform,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,sec-fetch-mode,sec-fetch-user,sec-fetch-dest,accept-encoding,accept-language"
	if order != want {
		t.Errorf("order:\n got %s\nwant %s", order, want)
	}
	if browserFamily("Mozilla/5.0 (Windows NT 10.0; rv:147.0) Gecko/20100101 Firefox/147.0") != profileFirefox {
		t.Error("Firefox was not detected")
	}
	if browserFamily("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/150.0.0.0 Safari/537.36") != profileChrome {
		t.Error("Chrome was not detected")
	}
}
