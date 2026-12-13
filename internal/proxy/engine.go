// Package proxy forwards requests to the configured target apps.
package proxy

import (
	"reflect"
	"sync"
	"sync/atomic"

	"reverseproxy/internal/config"
	"reverseproxy/internal/model"
	"reverseproxy/internal/store"
)

// Engine holds one AppProxy per app. Reads are lock-free: every change builds a
// new routing table and swaps it in.
type Engine struct {
	cfg   *config.Config
	log   func(store.LogEntry)
	table atomic.Pointer[table]
	mu    sync.Mutex // serialises Reload
}

type table struct {
	byID, bySubdomain, byPath map[string]*AppProxy
}

func NewEngine(cfg *config.Config, log func(store.LogEntry)) *Engine {
	e := &Engine{cfg: cfg, log: log}
	e.table.Store(&table{})
	return e
}

// Reload applies a new app list. Unchanged apps keep their connections and rate
// limits; disabled and deleted apps have their open connections closed.
func (e *Engine) Reload(apps []model.App) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	old := e.table.Load()
	next := &table{byID: map[string]*AppProxy{}, bySubdomain: map[string]*AppProxy{}, byPath: map[string]*AppProxy{}}

	for _, a := range apps {
		prev := old.byID[a.ID]
		p := prev
		if prev == nil || !reflect.DeepEqual(prev.App, a) {
			var err error
			if p, err = newAppProxy(e.cfg, a, e.log); err != nil {
				return err
			}
			if prev != nil {
				p.stats = prev.stats
			}
		}
		next.byID[a.ID] = p
		if a.Mode == model.ModePath {
			next.byPath[a.Slug] = p
		} else {
			next.bySubdomain[a.Slug] = p
		}
	}
	e.table.Store(next)

	for id, prev := range old.byID {
		cur := next.byID[id]
		if cur == prev {
			continue
		}
		if cur == nil || !cur.App.Enabled {
			prev.cancel()
		}
		prev.transport.CloseIdleConnections()
	}
	return nil
}

func (e *Engine) BySubdomain(slug string) *AppProxy { return e.table.Load().bySubdomain[slug] }
func (e *Engine) ByPath(slug string) *AppProxy      { return e.table.Load().byPath[slug] }
func (e *Engine) ByID(id string) *AppProxy          { return e.table.Load().byID[id] }

func (e *Engine) All() []*AppProxy {
	t := e.table.Load()
	out := make([]*AppProxy, 0, len(t.byID))
	for _, p := range t.byID {
		out = append(out, p)
	}
	return out
}
