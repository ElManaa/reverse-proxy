package proxy

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	stdhtml "html"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func newNonce() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "rpd" + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return base64.StdEncoding.EncodeToString(b[:])
}

// addCSPNonce lets the small injected script run on pages with a strict CSP.
func addCSPNonce(h http.Header, nonce string) {
	token := "'nonce-" + nonce + "'"
	for _, name := range []string{"Content-Security-Policy", "Content-Security-Policy-Report-Only"} {
		values := h[name]
		for i, policy := range values {
			if strings.Contains(policy, token) {
				continue
			}
			values[i] = addNonceToPolicy(policy, token)
		}
	}
}

func addNonceToPolicy(policy, token string) string {
	directives := strings.Split(policy, ";")
	found := false
	for i, d := range directives {
		words := strings.Fields(d)
		if len(words) == 0 {
			continue
		}
		switch strings.ToLower(words[0]) {
		case "script-src", "script-src-elem":
			directives[i] = strings.TrimSpace(d) + " " + token
			found = true
		}
	}
	if !found {
		for i, d := range directives {
			words := strings.Fields(d)
			if len(words) > 0 && strings.EqualFold(words[0], "default-src") {
				directives[i] = strings.TrimSpace(d) + " " + token
				found = true
			}
		}
	}
	if !found {
		directives = append(directives, "script-src "+token)
	}
	return strings.Join(directives, ";")
}

// headInjectHTML is inserted just before </head>. It holds the generic favicon
// link and a tiny script that keeps the custom title and icon in place even
// when the app updates them from JavaScript.
func headInjectHTML(title, iconURL, nonce string, stealth bool) string {
	var b strings.Builder
	if iconURL != "" {
		b.WriteString(`<link rel="icon" type="image/png" href="`)
		b.WriteString(stdhtml.EscapeString(iconURL))
		b.WriteString(`">`)
	}
	b.WriteString(`<script nonce="`)
	b.WriteString(stdhtml.EscapeString(nonce))
	b.WriteString(`">`)
	b.WriteString(enforceScript(title, iconURL, stealth))
	b.WriteString(`</script>`)
	return b.String()
}

const cookieBridgeJS = `function decName(n){if(n.indexOf("s_")!==0)return null;try{var s=n.slice(2).replace(/-/g,"+").replace(/_/g,"/");while(s.length%4)s+="=";return atob(s);}catch(e){return null;}}` +
	`function encName(n){if(/anthropic|claude/i.test(n)||/^(__host-ant|ant[_-]|ion[_-])/i.test(n)){try{return "s_"+btoa(n).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");}catch(e){}}return n;}` +
	`try{var cd=Object.getOwnPropertyDescriptor(Document.prototype,"cookie")||Object.getOwnPropertyDescriptor(HTMLDocument.prototype,"cookie");if(cd&&cd.get&&cd.set){Object.defineProperty(document,"cookie",{configurable:true,get:function(){return cd.get.call(document).split(/;\s*/).map(function(kv){var i=kv.indexOf("=");if(i<0)return kv;var o=decName(kv.slice(0,i));return (o!==null?o:kv.slice(0,i))+kv.slice(i);}).join("; ");},set:function(v){var i=v.indexOf("=");if(i<0){cd.set.call(document,v);return;}var n=v.slice(0,i).trim();cd.set.call(document,encName(n)+v.slice(i));}});}}catch(e){}`

func enforceScript(title, iconURL string, stealth bool) string {
	t, _ := json.Marshal(title)
	i, _ := json.Marshal(iconURL)
	js := `(function(){var t=__TITLE__,icon=__ICON__;` +
		`function lock(){try{Object.defineProperty(document,"title",{configurable:true,get:function(){return t;},set:function(){}});}catch(e){}}` +
		`function fixTitle(){if(!t)return;var el=document.querySelector("title");if(!el&&document.head){el=document.createElement("title");document.head.appendChild(el);}if(el&&el.textContent!==t){el.textContent=t;}if(document.title!==t){lock();}}` +
		`function fixIcon(){if(!icon)return;var links=document.querySelectorAll("link");var keep=null;for(var i=0;i<links.length;i++){var l=links[i];var rel=(l.getAttribute("rel")||"").toLowerCase();var href=l.getAttribute("href")||"";if(rel.indexOf("icon")>=0||href.toLowerCase().indexOf("favicon")>=0){if(href===icon){keep=l;}else{l.parentNode.removeChild(l);}}}if(!keep&&document.head){var n=document.createElement("link");n.rel="icon";n.type="image/png";n.href=icon;document.head.appendChild(n);}}` +
		`function fix(){fixTitle();fixIcon();}if(t)lock();fix();` +
		`if(window.MutationObserver){new MutationObserver(fix).observe(document.documentElement,{childList:true,subtree:true,characterData:true});}`
	if stealth {
		js += cookieBridgeJS
	}
	js += `})();`
	js = strings.Replace(js, "__TITLE__", safeJSONString(t), 1)
	js = strings.Replace(js, "__ICON__", safeJSONString(i), 1)
	return js
}

// safeJSONString prevents a title containing </script> from ending the tag.
func safeJSONString(b []byte) string {
	return strings.ReplaceAll(string(b), "</", `<\/`)
}
