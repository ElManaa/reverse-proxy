package proxy

import (
	"bytes"
	"compress/gzip"
	"fmt"
	stdhtml "html"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/net/html"
)

// Larger documents are passed on unchanged instead of being held in memory.
const maxRewrite = 16 << 20

type docKind int

const (
	kindOther docKind = iota
	kindHTML
	kindCSS
	kindJS
)

func docKindOf(contentType string) docKind {
	mt, _, _ := mime.ParseMediaType(contentType)
	switch mt {
	case "text/html", "application/xhtml+xml":
		return kindHTML
	case "text/css":
		return kindCSS
	case "text/javascript", "application/javascript", "application/x-javascript":
		return kindJS
	}
	return kindOther // JSON is data: editing it could corrupt what users saved
}

func (p *AppProxy) rewriteBody(res *http.Response) error {
	kind := docKindOf(res.Header.Get("Content-Type"))
	fixLinks := p.App.RewriteBody
	stealth := p.App.Stealth
	needsHead := p.App.PageTitle != "" || p.App.HideFavicon || stealth
	if kind == kindOther {
		if !stealth || !strings.Contains(strings.ToLower(res.Header.Get("Content-Type")), "json") {
			return nil
		}
	} else if !fixLinks && !needsHead && !stealth {
		return nil
	}
	enc := strings.ToLower(strings.TrimSpace(res.Header.Get("Content-Encoding")))
	if enc == "identity" {
		enc = ""
	}
	if !supportedEncoding(enc) {
		return nil // pass unknown encodings through untouched
	}
	if res.Request.Method == http.MethodHead {
		res.Header.Del("Content-Length") // the real length is only known after rewriting
		return nil
	}
	if res.StatusCode < 200 || res.StatusCode == http.StatusNoContent ||
		res.StatusCode == http.StatusPartialContent || res.StatusCode == http.StatusNotModified {
		return nil
	}

	raw := res.Body
	body, closers, err := decodeContent(raw, enc)
	if err != nil {
		if err == io.EOF { // empty body
			return nil
		}
		return err
	}
	doc, err := io.ReadAll(io.LimitReader(body, maxRewrite+1))
	if err != nil {
		closeAll(closers)
		return err
	}
	res.Header.Del("Content-Encoding")
	res.Header.Del("Content-Length")
	if len(doc) > maxRewrite {
		res.ContentLength = -1
		all := append(closers, raw)
		res.Body = readCloser{io.MultiReader(bytes.NewReader(doc), body), multiCloser(all)}
		return nil
	}
	closeAll(closers)
	raw.Close()

	if fixLinks {
		doc = p.urls.replace(doc)
	}
	if stealth {
		doc = p.rewriteStealthURLs(doc)
	}
	switch kind {
	case kindHTML:
		inject := ""
		if needsHead {
			nonce := newNonce()
			addCSPNonce(res.Header, nonce)
			iconURL := ""
			if p.App.HideFavicon {
				iconURL = p.iconURL()
			}
			inject = headInjectHTML(p.App.PageTitle, iconURL, nonce, p.App.Stealth)
		}
		doc = p.rewriteHTML(doc, fixLinks, inject)
	case kindCSS:
		if fixLinks {
			doc = p.rewriteCSS(doc)
		}
	}
	res.Body = io.NopCloser(bytes.NewReader(doc))
	res.ContentLength = int64(len(doc))
	res.Header.Set("Content-Length", strconv.Itoa(len(doc)))
	return nil
}

func supportedEncoding(enc string) bool {
	if enc == "" {
		return true
	}
	for _, part := range strings.Split(enc, ",") {
		switch strings.TrimSpace(strings.ToLower(part)) {
		case "", "identity", "gzip", "x-gzip", "br", "zstd":
		default:
			return false
		}
	}
	return true
}

// decodeContent undoes one or more Content-Encoding layers (listed outermost
// first) so the rewritten body can be served as plain identity.
func decodeContent(r io.Reader, encoding string) (io.Reader, []io.Closer, error) {
	if encoding == "" {
		return r, nil, nil
	}
	parts := strings.Split(encoding, ",")
	reader := r
	var closers []io.Closer
	for i := len(parts) - 1; i >= 0; i-- {
		switch part := strings.TrimSpace(strings.ToLower(parts[i])); part {
		case "", "identity":
		case "gzip", "x-gzip":
			gz, err := gzip.NewReader(reader)
			if err != nil {
				closeAll(closers)
				return nil, nil, err
			}
			reader = gz
			closers = append(closers, gz)
		case "br":
			reader = brotli.NewReader(reader)
		case "zstd":
			zr, err := zstd.NewReader(reader)
			if err != nil {
				closeAll(closers)
				return nil, nil, err
			}
			rc := zr.IOReadCloser()
			reader = rc
			closers = append(closers, rc)
		default:
			closeAll(closers)
			return nil, nil, fmt.Errorf("unsupported content-encoding %q", part)
		}
	}
	return reader, closers, nil
}

func closeAll(closers []io.Closer) {
	for _, c := range closers {
		_ = c.Close()
	}
}

// captureSnippet keeps the start of an error response for the log, puts the
// body back untouched for the visitor, and decodes it when needed.
func captureSnippet(res *http.Response, max int) string {
	if res.Body == nil || res.StatusCode < 400 || res.StatusCode == http.StatusNotModified {
		return ""
	}
	ct := strings.ToLower(res.Header.Get("Content-Type"))
	if !strings.Contains(ct, "text") && !strings.Contains(ct, "html") && !strings.Contains(ct, "json") && !strings.Contains(ct, "xml") {
		return ""
	}
	orig := res.Body
	buf := make([]byte, max)
	n, _ := io.ReadFull(io.LimitReader(orig, int64(max)), buf)
	if n == 0 {
		return ""
	}
	chunk := buf[:n]
	res.Body = readCloser{io.MultiReader(bytes.NewReader(chunk), orig), orig}
	decoded := chunk
	enc := strings.ToLower(strings.TrimSpace(res.Header.Get("Content-Encoding")))
	if enc != "" && enc != "identity" && supportedEncoding(enc) {
		if r, closers, err := decodeContent(bytes.NewReader(chunk), enc); err == nil {
			if b, err := io.ReadAll(io.LimitReader(r, int64(max))); err == nil {
				decoded = b
			}
			closeAll(closers)
		}
	}
	return sanitizeSnippet(string(decoded), 800)
}

type readCloser struct {
	io.Reader
	io.Closer
}

type multiCloser []io.Closer

func (m multiCloser) Close() error {
	var first error
	for _, c := range m {
		if err := c.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// ---- absolute URLs ----

// urlReplacer turns absolute URLs of the target into public ones, in plain
// ("https://host/x"), protocol-relative ("//host/x") and JSON-escaped
// ("https:\/\/host\/x") form, for http and ws schemes.
type urlReplacer struct {
	host       []byte // host[:port]
	base       []byte // base path, "" or "/base"
	baseEsc    []byte // the same with \/ for /
	to, toEsc  string // public host[:port][/prefix]
	httpScheme string
	wsScheme   string
}

func newURLReplacer(host, basePath, publicURL string) urlReplacer {
	scheme, to, _ := strings.Cut(publicURL, "://")
	esc := func(s string) string { return strings.ReplaceAll(s, "/", `\/`) }
	return urlReplacer{
		host: []byte(host), base: []byte(basePath), baseEsc: []byte(esc(basePath)),
		to: to, toEsc: esc(to),
		httpScheme: scheme + ":", wsScheme: strings.Replace(scheme, "http", "ws", 1) + ":",
	}
}

func (u urlReplacer) replace(b []byte) []byte {
	if !bytes.Contains(b, u.host) {
		return b
	}
	out := make([]byte, 0, len(b)+256)
	done, pos := 0, 0 // input copied so far, search position
	for {
		i := bytes.Index(b[pos:], u.host)
		if i < 0 {
			break
		}
		i += pos
		pos = i + len(u.host)

		// The host must follow // or \/\/.
		slashes, base, to := `//`, u.base, u.to
		if bytes.HasSuffix(b[:i], []byte(`\/\/`)) {
			slashes, base, to = `\/\/`, u.baseEsc, u.toEsc
		} else if !bytes.HasSuffix(b[:i], []byte(`//`)) {
			continue
		}
		end := i + len(u.host)
		if !bytes.HasPrefix(b[end:], base) {
			continue
		}
		if end += len(base); !atBoundary(b[end:]) {
			continue
		}

		start, scheme := i-len(slashes), ""
		if start > 0 && b[start-1] == ':' {
			word := start - 1
			for word > 0 && isAlnum(b[word-1]) {
				word--
			}
			switch strings.ToLower(string(b[word : start-1])) {
			case "http", "https":
				scheme = u.httpScheme
			case "ws", "wss":
				scheme = u.wsScheme
			default:
				continue // some other scheme, such as ftp://
			}
			start = word
		}
		if start < done {
			continue
		}
		out = append(out, b[done:start]...)
		out = append(out, scheme...)
		out = append(out, slashes...)
		out = append(out, to...)
		done, pos = end, end
	}
	return append(out, b[done:]...)
}

// atBoundary makes sure app.example.com does not match inside
// app.example.com.evil.net, app.example.community or app.example.com:8443.
func atBoundary(rest []byte) bool {
	if len(rest) == 0 {
		return true
	}
	switch c := rest[0]; {
	case isAlnum(c) || c == '-' || c == '_' || c == '@':
		return false
	case c == '.' || c == ':':
		return len(rest) < 2 || !isAlnum(rest[1])
	}
	return true
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// ---- HTML and CSS ----

var urlAttrs = map[string]bool{
	"href": true, "src": true, "action": true, "formaction": true, "poster": true,
	"data": true, "manifest": true, "background": true, "xlink:href": true,
	"data-src": true, "data-href": true,
}

// rewriteHTML maps root-relative links when public and target paths differ,
// removes integrity hashes from files this proxy may have edited, replaces the
// page title, strips the app's favicon links and injects our head snippet.
// Tags that need no change are copied byte for byte.
func (p *AppProxy) rewriteHTML(doc []byte, fixLinks bool, inject string) []byte {
	title := p.App.PageTitle
	hideFavicon := p.App.HideFavicon
	if !fixLinks && title == "" && !hideFavicon {
		return doc
	}
	if fixLinks && title == "" && !hideFavicon && !p.mapPaths && !bytes.Contains(doc, []byte("integrity")) {
		return doc
	}
	z := html.NewTokenizer(bytes.NewReader(doc))
	out := bytes.NewBuffer(make([]byte, 0, len(doc)+len(inject)+1024))
	read, inStyle, inTitle, titleDone, injected := 0, false, false, false, false
	escapedTitle := stdhtml.EscapeString(title)
	writeInject := func() {
		if inject != "" && !injected {
			out.WriteString(inject)
			injected = true
		}
	}
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			writeInject()
			out.Write(doc[read:])
			return out.Bytes()
		}
		raw := doc[read : read+len(z.Raw())]
		read += len(raw)
		switch tt {
		case html.TextToken:
			if inStyle && fixLinks {
				raw = p.rewriteCSS(raw)
			}
			if inTitle {
				if !titleDone {
					out.WriteString(escapedTitle)
					titleDone = true
				}
				continue
			}
			out.Write(raw)
		case html.StartTagToken, html.SelfClosingTagToken:
			tok := z.Token()
			drop := (hideFavicon && isIconLink(tok)) || (p.App.Stealth && isStealthNoiseLink(tok))
			changed := false
			if !drop && p.App.Stealth && tok.Data == "meta" {
				var dropMeta bool
				changed, dropMeta = p.rewriteStealthMeta(&tok)
				drop = dropMeta
			}
			if !drop {
				inStyle = fixLinks && tok.Data == "style" && tt == html.StartTagToken
				if tok.Data == "title" && tt == html.StartTagToken && title != "" && !titleDone {
					inTitle = true
				}
				if changed || (fixLinks && p.rewriteTag(&tok)) {
					out.WriteString(tok.String())
				} else {
					out.Write(raw)
				}
			} else {
				inStyle = false
			}
		default:
			if tt == html.EndTagToken {
				tok := z.Token()
				if tok.Data == "head" {
					writeInject()
				}
				if inTitle && tok.Data == "title" {
					if !titleDone {
						out.WriteString(escapedTitle)
						titleDone = true
					}
					inTitle = false
				}
				inStyle = false
			} else {
				inStyle = false
			}
			out.Write(raw)
		}
	}
}

func isIconLink(tok html.Token) bool {
	if tok.Data != "link" {
		return false
	}
	rel, href := "", ""
	for _, a := range tok.Attr {
		switch a.Key {
		case "rel":
			rel = strings.ToLower(a.Val)
		case "href":
			href = strings.ToLower(a.Val)
		}
	}
	if strings.Contains(rel, "icon") || strings.Contains(href, "favicon") || strings.Contains(href, "apple-touch-icon") {
		return true
	}
	return (strings.Contains(rel, "preload") || strings.Contains(rel, "prefetch")) &&
		(strings.Contains(href, "icon") || strings.Contains(href, "/logo"))
}

func isStealthNoiseLink(tok html.Token) bool {
	if tok.Data != "link" {
		return false
	}
	rel := ""
	for _, a := range tok.Attr {
		if a.Key == "rel" {
			rel = strings.ToLower(a.Val)
		}
	}
	return strings.Contains(rel, "manifest") || strings.Contains(rel, "preconnect") || strings.Contains(rel, "dns-prefetch")
}

// rewriteStealthMeta hides app names and generator hints in the HTML head.
func (p *AppProxy) rewriteStealthMeta(tok *html.Token) (changed, drop bool) {
	if !p.App.Stealth || tok.Data != "meta" {
		return false, false
	}
	key := ""
	for _, a := range tok.Attr {
		switch a.Key {
		case "name", "property", "itemprop":
			key = strings.ToLower(strings.TrimSpace(a.Val))
		}
	}
	if key == "" {
		return false, false
	}
	if key == "generator" {
		return true, true
	}
	switch key {
	case "application-name", "apple-mobile-web-app-title", "og:site_name", "og:title", "twitter:title", "twitter:site":
		if p.App.PageTitle == "" {
			return false, false
		}
		for i := range tok.Attr {
			if tok.Attr[i].Key == "content" {
				if tok.Attr[i].Val == p.App.PageTitle {
					return false, false
				}
				tok.Attr[i].Val = p.App.PageTitle
				return true, false
			}
		}
		tok.Attr = append(tok.Attr, html.Attribute{Key: "content", Val: p.App.PageTitle})
		return true, false
	}
	return false, false
}

// rewriteTag reports whether it changed anything.
func (p *AppProxy) rewriteTag(tok *html.Token) bool {
	changed, ownFile, refresh, integrity := false, false, false, -1
	for i := range tok.Attr {
		a := &tok.Attr[i]
		switch a.Key {
		case "integrity":
			integrity = i
		case "http-equiv":
			refresh = strings.EqualFold(a.Val, "refresh")
		case "href", "src":
			v := strings.TrimSpace(a.Val)
			external := strings.HasPrefix(v, "//") || strings.Contains(v, "://")
			ownFile = !external || strings.HasPrefix(v, p.publicURL)
		}
		if !p.mapPaths {
			continue
		}
		old := a.Val
		switch {
		case urlAttrs[a.Key]:
			a.Val = p.publicLink(a.Val)
		case a.Key == "srcset" || a.Key == "imagesrcset":
			list := strings.Split(a.Val, ",")
			for j, s := range list {
				trimmed := strings.TrimLeft(s, " \t\r\n")
				list[j] = s[:len(s)-len(trimmed)] + p.publicLink(trimmed)
			}
			a.Val = strings.Join(list, ",")
		case a.Key == "style":
			a.Val = string(p.rewriteCSS([]byte(a.Val)))
		}
		changed = changed || a.Val != old
	}
	if refresh && p.mapPaths {
		for i := range tok.Attr {
			if a := &tok.Attr[i]; a.Key == "content" {
				a.Val = p.mapRefresh(a.Val)
				changed = true
			}
		}
	}
	if integrity >= 0 && ownFile {
		tok.Attr = append(tok.Attr[:integrity], tok.Attr[integrity+1:]...)
		changed = true
	}
	return changed
}

// publicLink maps a root-relative link ("/x") to the app's public path.
func (p *AppProxy) publicLink(link string) string {
	if !strings.HasPrefix(link, "/") || strings.HasPrefix(link, "//") {
		return link
	}
	end := strings.IndexAny(link, "?# ")
	if end < 0 {
		end = len(link)
	}
	path, ok := p.publicPath(link[:end])
	if !ok {
		return p.targetOrigin + link
	}
	return path + link[end:]
}

var cssURL = regexp.MustCompile(`(?i)(url\(\s*['"]?|@import\s+['"])(/[^/'")\s][^'")\s]*)`)

func (p *AppProxy) rewriteCSS(css []byte) []byte {
	if !p.mapPaths {
		return css
	}
	return cssURL.ReplaceAllFunc(css, func(m []byte) []byte {
		s := cssURL.FindSubmatch(m)
		return append(append([]byte{}, s[1]...), p.publicLink(string(s[2]))...)
	})
}
