package proxy

import (
	"fmt"
	"html/template"
	"net/http"
	"strings"
)

var errorTmpl = template.Must(template.New("error").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}}</title>
<style>
:root{color-scheme:light dark}
body{margin:0;min-height:100vh;display:grid;place-items:center;font:16px/1.5 system-ui,sans-serif;background:light-dark(#f3f5f8,#10141b);color:light-dark(#18202c,#e4e9f1)}
main{max-width:26rem;padding:2rem}
h1{font-size:1.375rem;line-height:1.3;margin:0 0 .5rem}
p{margin:0 0 1rem;color:light-dark(#505c6d,#9aa7b8)}
small{font-family:ui-monospace,Consolas,monospace;color:light-dark(#647084,#8592a5)}
</style>
<main><h1>{{.Title}}</h1><p>{{.Text}}</p><small>{{.Code}} from the reverse proxy</small></main>
</html>`))

// ErrorPage answers with a small HTML page for people and plain text for code.
// It never contains the underlying error, which may name internal hosts.
func ErrorPage(w http.ResponseWriter, r *http.Request, code int, title, text string) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if !strings.Contains(r.Header.Get("Accept"), "text/html") {
		h.Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(code)
		fmt.Fprintf(w, "%s. %s\n", title, text)
		return
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	errorTmpl.Execute(w, map[string]any{"Title": title, "Text": text, "Code": code})
}
