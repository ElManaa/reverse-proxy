package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Token kinds. Each is only accepted where it was meant to be used.
const (
	KindSession = "session" // dashboard cookie
	KindGrant   = "grant"   // one-minute hand-over from the dashboard to an app host
	KindGate    = "gate"    // per-app cookie that lets a visitor through
)

type Claims struct {
	Kind    string `json:"knd"`
	Session string `json:"sid"`
	App     string `json:"app,omitempty"`
	Expires int64  `json:"exp"`
}

var (
	ErrToken  = errors.New("invalid token")
	b64       = base64.RawURLEncoding
	jwtHeader = b64.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
)

// Sign returns an HS256 JWT. The header is fixed, and Verify accepts nothing
// else, so there is no algorithm to confuse.
func (m *Manager) Sign(c Claims) string {
	body, _ := json.Marshal(c)
	msg := jwtHeader + "." + b64.EncodeToString(body)
	return msg + "." + b64.EncodeToString(m.mac(msg))
}

// Verify checks signature, kind, expiry and that the session still exists.
func (m *Manager) Verify(token, kind string) (Claims, error) {
	var c Claims
	i := strings.LastIndexByte(token, '.')
	if i < 0 || !strings.HasPrefix(token, jwtHeader+".") {
		return c, ErrToken
	}
	sig, err := b64.DecodeString(token[i+1:])
	if err != nil || !hmac.Equal(sig, m.mac(token[:i])) {
		return c, ErrToken
	}
	body, err := b64.DecodeString(token[len(jwtHeader)+1 : i])
	if err != nil || json.Unmarshal(body, &c) != nil {
		return c, ErrToken
	}
	if c.Kind != kind || time.Now().Unix() >= c.Expires || !m.alive(c.Session) {
		return c, ErrToken
	}
	return c, nil
}

func (m *Manager) mac(msg string) []byte {
	h := hmac.New(sha256.New, m.key)
	h.Write([]byte(msg))
	return h.Sum(nil)
}
