// Package auth handles the admin password, sessions and signed tokens.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"sync"
	"time"
)

const SessionTTL = 24 * time.Hour

// SessionStore persists sessions so a restart does not log anyone out.
type SessionStore interface {
	SaveSession(id string, expires time.Time) error
	DeleteSession(id string) error
	LoadSessions() (map[string]time.Time, error)
}

type Manager struct {
	key      []byte
	password [32]byte
	store    SessionStore

	mu       sync.RWMutex
	sessions map[string]time.Time
}

func NewManager(secret []byte, password string, store SessionStore) (*Manager, error) {
	if password == "" {
		return nil, errors.New("no admin password")
	}
	// Mixing the password into the key means changing it ends every session.
	h := hmac.New(sha256.New, secret)
	h.Write([]byte(password))
	sessions, err := store.LoadSessions()
	if err != nil {
		return nil, err
	}
	return &Manager{key: h.Sum(nil), password: sha256.Sum256([]byte(password)), store: store, sessions: sessions}, nil
}

func (m *Manager) CheckPassword(p string) bool {
	sum := sha256.Sum256([]byte(p))
	return subtle.ConstantTimeCompare(sum[:], m.password[:]) == 1
}

// Start creates a session and returns its cookie token.
func (m *Manager) Start() (string, time.Time, error) {
	id, exp := rand.Text(), time.Now().Add(SessionTTL)
	if err := m.store.SaveSession(id, exp); err != nil {
		return "", exp, err
	}
	m.mu.Lock()
	for k, e := range m.sessions {
		if time.Now().After(e) {
			delete(m.sessions, k)
		}
	}
	m.sessions[id] = exp
	m.mu.Unlock()
	return m.Sign(Claims{Kind: KindSession, Session: id, Expires: exp.Unix()}), exp, nil
}

// End revokes a session, and with it every app cookie issued from it.
func (m *Manager) End(id string) error {
	m.mu.Lock()
	delete(m.sessions, id)
	m.mu.Unlock()
	return m.store.DeleteSession(id)
}

func (m *Manager) alive(id string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	exp, ok := m.sessions[id]
	return ok && time.Now().Before(exp)
}
