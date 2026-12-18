package proxy

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"path"
	"strconv"
	"strings"
)

// genericFaviconPNG is a small neutral document icon. It keeps the proxied
// app's real favicon out of the tab, history and browser icon cache.
var genericFaviconPNG = buildGenericFavicon()

func buildGenericFavicon() []byte {
	const size = 32
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	bg := color.NRGBA{0xE5, 0xE7, 0xEB, 0xFF}
	paper := color.NRGBA{0xFF, 0xFF, 0xFF, 0xFF}
	line := color.NRGBA{0x9C, 0xA3, 0xAF, 0xFF}
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if (x < 4 || x > 27) && (y < 4 || y > 27) {
				continue
			}
			img.Set(x, y, bg)
		}
	}
	for y := 6; y <= 25; y++ {
		for x := 9; x <= 22; x++ {
			c := paper
			if x == 9 || x == 22 || y == 6 || y == 25 {
				c = line
			}
			if (x == 11 || x == 20) && (y == 14 || y == 15 || y == 19 || y == 20) {
				c = line
			}
			img.Set(x, y, c)
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

func (p *AppProxy) iconPath() string { return p.prefix + "/__rpd/favicon.png" }
func (p *AppProxy) iconURL() string  { return p.publicURL + "/__rpd/favicon.png" }

func (p *AppProxy) isFaviconRequest(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if r.URL.Path == p.iconPath() {
		return true
	}
	if p.prefix != "" && !strings.HasPrefix(r.URL.Path, p.prefix+"/") {
		return false
	}
	switch strings.ToLower(path.Base(r.URL.Path)) {
	case "favicon.ico", "favicon.png", "favicon.svg",
		"apple-touch-icon.png", "apple-touch-icon-precomposed.png", "mask-icon.svg":
		return true
	}
	return false
}

func (p *AppProxy) serveFavicon(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "image/png")
	h.Set("Content-Length", strconv.Itoa(len(genericFaviconPNG)))
	h.Set("Cache-Control", "public, max-age=86400")
	h.Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(genericFaviconPNG)
}
