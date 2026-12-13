package proxy

import (
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// limiter is a token bucket per client. A client may burst up to one minute's
// worth of requests, because a single SaaS page can load hundreds of files.
type limiter struct {
	rpm       int
	mu        sync.Mutex
	clients   map[string]*client
	nextSweep time.Time
}

type client struct {
	bucket *rate.Limiter
	seen   time.Time
}

func newLimiter(rpm int) *limiter {
	return &limiter{rpm: rpm, clients: map[string]*client{}}
}

func (l *limiter) allow(ip string) bool {
	key, now := clientKey(ip), time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.After(l.nextSweep) {
		for k, c := range l.clients {
			if now.Sub(c.seen) > 2*time.Minute { // its bucket is full again by now
				delete(l.clients, k)
			}
		}
		l.nextSweep = now.Add(time.Minute)
	}
	c := l.clients[key]
	if c == nil {
		c = &client{bucket: rate.NewLimiter(rate.Limit(float64(l.rpm)/60), l.rpm)}
		l.clients[key] = c
	}
	c.seen = now
	return c.bucket.AllowN(now, 1)
}

// clientKey groups IPv6 addresses by /64, since one visitor owns a whole block.
func clientKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Unmap().Is4() {
		return ip
	}
	pfx, err := a.WithZone("").Prefix(64)
	if err != nil {
		return ip
	}
	return pfx.String()
}
