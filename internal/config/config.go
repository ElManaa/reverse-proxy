// Package config reads all runtime settings from environment variables.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	BaseDomain   string // e.g. proxy.mydomain.com
	AdminHost    string // e.g. admin.proxy.mydomain.com
	AdminSub     string // e.g. admin
	Subdomains   bool   // false when BASE_DOMAIN has no wildcard, such as *.up.railway.app
	PublicScheme string // what browsers see: https (behind Caddy) or http (local)
	PublicPort   string // empty when it is the scheme's default port

	AdminPassword string
	JWTSecret     []byte

	Port         string // public listener (dashboard + proxied apps)
	InternalPort string // health + Caddy's certificate check; never expose it

	DataDir        string
	TrustProxy     bool   // take the client IP from ClientIPHeader
	ClientIPHeader string // set by the proxy in front of us
	HealthInterval time.Duration
	LogKeep        int // access log rows kept per app
}

const minPassword = 12

var labelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func Load() (*Config, error) {
	c := &Config{
		BaseDomain:    strings.ToLower(strings.Trim(env("BASE_DOMAIN", "localhost"), ". ")),
		AdminSub:      strings.ToLower(env("ADMIN_SUBDOMAIN", "admin")),
		PublicScheme:  env("PUBLIC_SCHEME", "https"),
		PublicPort:    env("PUBLIC_PORT", ""),
		AdminPassword: os.Getenv("ADMIN_PASSWORD"),
		Port:          env("PORT", "8080"),
		InternalPort:  env("INTERNAL_PORT", "8081"),
		DataDir:       env("DATA_DIR", "./data"),

		ClientIPHeader: env("CLIENT_IP_HEADER", "X-Forwarded-For"),
	}

	if strings.ContainsAny(c.BaseDomain, "/: ") {
		return nil, fmt.Errorf("BASE_DOMAIN must be a bare host name such as proxy.example.com, got %q", c.BaseDomain)
	}
	if !labelRe.MatchString(c.AdminSub) {
		return nil, fmt.Errorf("ADMIN_SUBDOMAIN must be a single DNS label, got %q", c.AdminSub)
	}
	c.AdminHost = strings.ToLower(env("ADMIN_HOST", c.AdminSub+"."+c.BaseDomain))
	if strings.ContainsAny(c.AdminHost, "/: ") || c.AdminHost == c.BaseDomain {
		return nil, fmt.Errorf("ADMIN_HOST must be a bare host name other than BASE_DOMAIN, got %q", c.AdminHost)
	}

	switch c.PublicScheme {
	case "https":
		if c.PublicPort == "443" {
			c.PublicPort = ""
		}
	case "http":
		if c.PublicPort == "80" {
			c.PublicPort = ""
		}
	default:
		return nil, fmt.Errorf("PUBLIC_SCHEME must be http or https, got %q", c.PublicScheme)
	}

	// Empty is allowed here: main then serves only a setup notice.
	if c.AdminPassword != "" && len(c.AdminPassword) < minPassword {
		return nil, fmt.Errorf("ADMIN_PASSWORD must be at least %d characters", minPassword)
	}

	var err error
	if c.Subdomains, err = strconv.ParseBool(env("SUBDOMAINS", "true")); err != nil {
		return nil, fmt.Errorf("SUBDOMAINS must be true or false")
	}
	if c.TrustProxy, err = strconv.ParseBool(env("TRUST_PROXY", "false")); err != nil {
		return nil, fmt.Errorf("TRUST_PROXY must be true or false")
	}
	if c.HealthInterval, err = time.ParseDuration(env("HEALTH_INTERVAL", "60s")); err != nil || c.HealthInterval < 5*time.Second {
		return nil, errors.New("HEALTH_INTERVAL must be a duration of at least 5s, e.g. 60s")
	}
	if c.LogKeep, err = strconv.Atoi(env("LOG_KEEP", "5000")); err != nil || c.LogKeep < 1 {
		return nil, errors.New("LOG_KEEP must be a positive number")
	}

	if err := os.MkdirAll(c.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create DATA_DIR: %w", err)
	}
	if c.JWTSecret, err = loadSecret(os.Getenv("JWT_SECRET"), c.DataDir); err != nil {
		return nil, err
	}
	return c, nil
}

// loadSecret uses JWT_SECRET when set, otherwise a random one that is created
// on first start and kept next to the database.
func loadSecret(fromEnv, dir string) ([]byte, error) {
	if fromEnv != "" {
		if len(fromEnv) < 32 {
			return nil, errors.New("JWT_SECRET must be at least 32 characters (or leave it empty to generate one)")
		}
		return []byte(fromEnv), nil
	}
	path := filepath.Join(dir, "jwt-secret")
	if b, err := os.ReadFile(path); err == nil && len(b) >= 32 {
		return b, nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	raw := make([]byte, 32)
	rand.Read(raw)
	b := []byte(hex.EncodeToString(raw))
	return b, os.WriteFile(path, b, 0o600)
}

// Origin builds scheme://host[:port] for a host served by this instance.
func (c *Config) Origin(host string) string {
	if c.PublicPort != "" {
		host = net.JoinHostPort(host, c.PublicPort)
	}
	return c.PublicScheme + "://" + host
}

// OwnHost reports whether a host name belongs to this instance.
func (c *Config) OwnHost(h string) bool {
	h = strings.ToLower(h)
	return h == c.BaseDomain || h == c.AdminHost || strings.HasSuffix(h, "."+c.BaseDomain)
}

func (c *Config) AdminOrigin() string { return c.Origin(c.AdminHost) }
func (c *Config) Secure() bool        { return c.PublicScheme == "https" }

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}
