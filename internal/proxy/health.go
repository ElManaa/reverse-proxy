package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

const (
	StatusUnknown  = "unknown"
	StatusActive   = "active"
	StatusError    = "error"
	StatusDisabled = "disabled"
)

const checkTimeout = 15 * time.Second

// Health is what the dashboard shows for an app.
type Health struct {
	Status      string     `json:"status"`
	Note        string     `json:"note"` // hint from the last check
	LatencyMS   int64      `json:"latency_ms"`
	CheckedAt   *time.Time `json:"checked_at"`
	LastError   string     `json:"last_error"`
	LastErrorAt *time.Time `json:"last_error_at"`
	Requests    int64      `json:"requests"` // since the server started
}

type stats struct {
	requests atomic.Int64
	failing  atomic.Bool
	mu       sync.Mutex
	h        Health
}

// ok is called for every answer from the target. Only the first one after a
// failure has to take the lock.
func (s *stats) ok() {
	if s.failing.CompareAndSwap(true, false) {
		s.mu.Lock()
		s.h.Status = StatusActive
		s.mu.Unlock()
	}
}

func (s *stats) fail(err error) {
	now := time.Now()
	s.mu.Lock()
	s.h.Status, s.h.LastError, s.h.LastErrorAt = StatusError, err.Error(), &now
	s.mu.Unlock()
	s.failing.Store(true)
}

func (p *AppProxy) Health() Health {
	p.stats.mu.Lock()
	h := p.stats.h
	p.stats.mu.Unlock()
	h.Requests = p.stats.requests.Load()
	if !p.App.Enabled {
		h.Status = StatusDisabled
	} else if h.Status == "" {
		h.Status = StatusUnknown
	}
	return h
}

// Check asks the target for its start page and records the outcome.
func (p *AppProxy) Check(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, checkTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.App.TargetURL+"/", nil)
	if err != nil {
		p.stats.fail(err)
		return
	}
	setHealthHeaders(req)
	p.setCustomHeaders(req)

	start, note := time.Now(), ""
	res, err := p.transport.RoundTrip(req) // does not follow redirects
	latency := time.Since(start).Milliseconds()
	if parent.Err() != nil {
		return // shutting down, not a verdict on the target
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		err = fmt.Errorf("no answer within %d seconds", int(checkTimeout.Seconds()))
	case err == nil:
		status := res.StatusCode
		server, cfm, ray := res.Header.Get("Server"), res.Header.Get("Cf-Mitigated"), res.Header.Get("Cf-Ray")
		res.Body.Close()
		note = p.checkNote(res)
		if res.StatusCode >= 500 {
			err = fmt.Errorf("the target answered %s", res.Status)
		} else if p.redirectsToHTTPS(res, res.Header.Get("Location")) {
			err = errHTTPSRequired
		}
		attrs := []any{"app", p.App.Slug, "url", p.App.TargetURL, "status", status, "latency_ms", latency,
			"server", server, "cf_mitigated", cfm, "cf_ray", ray}
		if note != "" {
			attrs = append(attrs, "note", note)
		}
		if err != nil {
			attrs = append(attrs, "error", err.Error())
			slog.Warn("health check", attrs...)
		} else {
			slog.Info("health check", attrs...)
		}
	}
	if err != nil {
		p.stats.fail(err)
		if parent.Err() == nil {
			slog.Warn("health check failed", "app", p.App.Slug, "url", p.App.TargetURL, "error", err.Error())
		}
	}

	now := time.Now()
	p.stats.mu.Lock()
	defer p.stats.mu.Unlock()
	p.stats.h.CheckedAt, p.stats.h.LatencyMS, p.stats.h.Note = &now, latency, note
	if err == nil {
		p.stats.h.Status = StatusActive
		p.stats.failing.Store(false)
	}
}

func (p *AppProxy) checkNote(res *http.Response) string {
	if loc, err := url.Parse(res.Header.Get("Location")); err == nil && loc.Host != "" && !p.isTargetHost(loc) {
		return fmt.Sprintf("Redirects to %s. Visitors leave the proxy there.", loc.Host)
	}
	if res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusTooManyRequests {
		return fmt.Sprintf("The target answered %d. It may block automated traffic or this server's IP address.", res.StatusCode)
	}
	return ""
}

// RunHealthChecks checks every enabled app now and then on each interval.
func (e *Engine) RunHealthChecks(ctx context.Context) {
	t := time.NewTicker(e.cfg.HealthInterval)
	defer t.Stop()
	slots := make(chan struct{}, 8)
	for {
		var wg sync.WaitGroup
		for _, p := range e.All() {
			if !p.App.Enabled {
				continue
			}
			slots <- struct{}{}
			wg.Go(func() {
				defer func() { <-slots }()
				p.Check(ctx)
			})
		}
		wg.Wait()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
