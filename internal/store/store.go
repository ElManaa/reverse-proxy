// Package store keeps apps, sessions and access logs in one SQLite file.
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"reverseproxy/internal/model"
)

var (
	ErrNotFound = errors.New("app not found")
	ErrConflict = errors.New("That public address is already used by another app.")
)

const schema = `
CREATE TABLE IF NOT EXISTS apps (
	id     TEXT PRIMARY KEY,
	mode   TEXT NOT NULL,
	slug   TEXT NOT NULL,
	config TEXT NOT NULL,
	UNIQUE (mode, slug)
);
CREATE TABLE IF NOT EXISTS sessions (
	id      TEXT PRIMARY KEY,
	expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS access_logs (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	app_id      TEXT NOT NULL,
	ts          INTEGER NOT NULL,
	ip          TEXT NOT NULL,
	method      TEXT NOT NULL,
	path        TEXT NOT NULL,
	status        INTEGER NOT NULL,
	target_status INTEGER NOT NULL DEFAULT 0,
	note          TEXT NOT NULL DEFAULT '',
	bytes         INTEGER NOT NULL,
	duration_ms   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS access_logs_app ON access_logs (app_id, id);
`

type Store struct {
	db      *sql.DB
	logs    chan LogEntry
	logKeep int
	stop    chan struct{}
	done    sync.WaitGroup
}

func Open(dir string, logKeep int) (*Store, error) {
	path := filepath.Join(dir, "rpd.db")
	// Create the file ourselves: it can hold API tokens, so only the owner reads it.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	f.Close()
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("prepare database: %w", err)
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate database: %w", err)
	}
	s := &Store{db: db, logs: make(chan LogEntry, 4096), logKeep: logKeep, stop: make(chan struct{})}
	s.done.Add(1)
	go s.writeLogs()
	return s, nil
}

// migrate adds diagnostic columns to databases created by older versions.
func migrate(db *sql.DB) error {
	rows, err := db.Query(`PRAGMA table_info(access_logs)`)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for rows.Next() {
		var cid, notNull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		have[name] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if !have["target_status"] {
		if _, err := db.Exec(`ALTER TABLE access_logs ADD COLUMN target_status INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	if !have["note"] {
		if _, err := db.Exec(`ALTER TABLE access_logs ADD COLUMN note TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Close() error {
	close(s.stop)
	s.done.Wait()
	return s.db.Close()
}

// ---- apps ----

func (s *Store) Apps() ([]model.App, error) {
	rows, err := s.db.Query(`SELECT config FROM apps`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	apps := []model.App{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		a, err := model.Decode([]byte(raw))
		if err != nil {
			return nil, err
		}
		apps = append(apps, a)
	}
	return apps, rows.Err()
}

func (s *Store) App(id string) (model.App, error) {
	var raw string
	err := s.db.QueryRow(`SELECT config FROM apps WHERE id = ?`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return model.App{}, ErrNotFound
	} else if err != nil {
		return model.App{}, err
	}
	return model.Decode([]byte(raw))
}

// SaveApps inserts or updates all given apps, or none. With replace set, every
// app that is not in the list is deleted.
func (s *Store) SaveApps(apps []model.App, replace bool) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if replace {
		if _, err := tx.Exec(`DELETE FROM apps`); err != nil {
			return err
		}
	}
	for _, a := range apps {
		raw, err := json.Marshal(a)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO apps (id, mode, slug, config) VALUES (?, ?, ?, ?)
			ON CONFLICT (id) DO UPDATE SET mode = excluded.mode, slug = excluded.slug, config = excluded.config`,
			a.ID, a.Mode, a.Slug, string(raw))
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return ErrConflict
			}
			return err
		}
	}
	if replace {
		if _, err := tx.Exec(`DELETE FROM access_logs WHERE app_id NOT IN (SELECT id FROM apps)`); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) DeleteApp(id string) error {
	res, err := s.db.Exec(`DELETE FROM apps WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	_, err = s.db.Exec(`DELETE FROM access_logs WHERE app_id = ?`, id)
	return err
}

// ---- sessions ----

func (s *Store) SaveSession(id string, expires time.Time) error {
	if _, err := s.db.Exec(`DELETE FROM sessions WHERE expires < ?`, time.Now().Unix()); err != nil {
		return err
	}
	_, err := s.db.Exec(`INSERT INTO sessions (id, expires) VALUES (?, ?)`, id, expires.Unix())
	return err
}

func (s *Store) DeleteSession(id string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE id = ?`, id)
	return err
}

func (s *Store) LoadSessions() (map[string]time.Time, error) {
	rows, err := s.db.Query(`SELECT id, expires FROM sessions WHERE expires > ?`, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var id string
		var exp int64
		if err := rows.Scan(&id, &exp); err != nil {
			return nil, err
		}
		out[id] = time.Unix(exp, 0)
	}
	return out, rows.Err()
}

// ---- access logs ----

type LogEntry struct {
	AppID        string    `json:"-"`
	Time         time.Time `json:"time"`
	IP           string    `json:"ip"`
	Method       string    `json:"method"`
	Path         string    `json:"path"` // never includes the query string
	Status       int       `json:"status"`
	TargetStatus int       `json:"target_status,omitempty"`
	Note         string    `json:"note,omitempty"`
	Bytes        int64     `json:"bytes"`
	DurationMS   int64     `json:"duration_ms"`
}

// Log queues an entry. It never blocks a request: if the disk cannot keep up,
// entries are dropped.
func (s *Store) Log(e LogEntry) {
	select {
	case s.logs <- e:
	default:
	}
}

func (s *Store) Logs(appID string, limit int) ([]LogEntry, error) {
	rows, err := s.db.Query(`SELECT ts, ip, method, path, status, target_status, note, bytes, duration_ms
		FROM access_logs WHERE app_id = ? ORDER BY id DESC LIMIT ?`, appID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LogEntry{}
	for rows.Next() {
		var e LogEntry
		var ts int64
		if err := rows.Scan(&ts, &e.IP, &e.Method, &e.Path, &e.Status, &e.TargetStatus, &e.Note, &e.Bytes, &e.DurationMS); err != nil {
			return nil, err
		}
		e.Time = time.UnixMilli(ts)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) writeLogs() {
	defer s.done.Done()
	flush, prune := time.NewTicker(time.Second), time.NewTicker(5*time.Minute)
	defer flush.Stop()
	defer prune.Stop()
	for {
		select {
		case <-flush.C:
			s.flushLogs()
		case <-prune.C:
			s.pruneLogs()
		case <-s.stop:
			s.flushLogs()
			return
		}
	}
}

func (s *Store) flushLogs() {
	n := len(s.logs)
	if n == 0 {
		return
	}
	err := func() error {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		// The EXISTS check keeps late entries of a deleted app out.
		st, err := tx.Prepare(`INSERT INTO access_logs (app_id, ts, ip, method, path, status, target_status, note, bytes, duration_ms)
			SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10 WHERE EXISTS (SELECT 1 FROM apps WHERE id = ?1)`)
		if err != nil {
			return err
		}
		defer st.Close()
		for range n {
			e := <-s.logs
			if _, err := st.Exec(e.AppID, e.Time.UnixMilli(), e.IP, e.Method, e.Path, e.Status, e.TargetStatus, e.Note, e.Bytes, e.DurationMS); err != nil {
				return err
			}
		}
		return tx.Commit()
	}()
	if err != nil {
		slog.Error("write access logs", "err", err)
	}
}

func (s *Store) pruneLogs() {
	_, err := s.db.Exec(`DELETE FROM access_logs WHERE id IN (
		SELECT id FROM (SELECT id, ROW_NUMBER() OVER (PARTITION BY app_id ORDER BY id DESC) AS n FROM access_logs)
		WHERE n > ?)`, s.logKeep)
	if err != nil {
		slog.Error("prune access logs", "err", err)
	}
}
