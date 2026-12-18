package proxy

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/klauspost/compress/zstd"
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
