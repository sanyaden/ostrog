// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

// Package shared keeps the small state that every ostrog process of one deployment has
// to see: sign-ins in progress, sessions of the web interface and the like. It lives in
// one table beside the audit log, so with the log in PostgreSQL every process reads and
// writes the same entries. Memory gives the same store for one process without a database.
package shared

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Store holds entries by kind and key. Every entry expires. It is safe for concurrent use.
type Store struct {
	db       *sql.DB
	postgres bool
	now      func() time.Time

	mu  sync.Mutex
	mem map[string]map[string]entry // kind -> key -> entry; used when db is nil
}

type entry struct {
	value   string
	expires int64
}

// ErrFull is returned by Add when the kind already holds its maximum of live entries.
var ErrFull = errors.New("shared state: too many entries of this kind")

// Memory returns a store that lives in this process only.
func Memory() *Store {
	return &Store{now: time.Now, mem: map[string]map[string]entry{}}
}

// Open prepares the table shared_state in db, which is the audit log's database. When
// the table exists nothing is changed, so the service can run as a role that may only
// SELECT, INSERT, UPDATE and DELETE there.
func Open(ctx context.Context, db *sql.DB, postgres bool) (*Store, error) {
	s := &Store{db: db, postgres: postgres, now: time.Now}
	exists := `SELECT count(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'shared_state'`
	if postgres {
		exists = `SELECT to_regclass('shared_state') IS NOT NULL`
	}
	var ready bool
	if err := db.QueryRowContext(ctx, exists).Scan(&ready); err != nil {
		return nil, fmt.Errorf("shared state: %w", err)
	}
	if ready {
		return s, nil
	}
	stmt := `CREATE TABLE IF NOT EXISTS shared_state (kind TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, expires BIGINT NOT NULL, PRIMARY KEY (kind, key))`
	if _, err := db.ExecContext(ctx, stmt); err != nil {
		return nil, fmt.Errorf("shared state: the table shared_state does not exist and could not be created (%w); start ostrog once as the role that owns the audit table, then grant the service's role SELECT, INSERT, UPDATE and DELETE on shared_state", err)
	}
	return s, nil
}

// SetClock replaces the clock, for tests.
func (s *Store) SetClock(now func() time.Time) { s.now = now }

// InDatabase reports whether the entries live in a database, where other processes see them.
func (s *Store) InDatabase() bool { return s.db != nil }

func (s *Store) q(stmt string) string {
	if !s.postgres {
		return stmt
	}
	var b strings.Builder
	n := 0
	for _, c := range stmt {
		if c == '?' {
			n++
			b.WriteString("$" + strconv.Itoa(n))
			continue
		}
		b.WriteRune(c)
	}
	return b.String()
}

func (s *Store) kind(kind string) map[string]entry {
	m := s.mem[kind]
	if m == nil {
		m = map[string]entry{}
		s.mem[kind] = m
	}
	return m
}

// Put stores value under kind and key until expires, replacing what was there.
func (s *Store) Put(ctx context.Context, kind, key, value string, expires time.Time) error {
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.kind(kind)[key] = entry{value, expires.Unix()}
		return nil
	}
	_, err := s.db.ExecContext(ctx, s.q(`INSERT INTO shared_state (kind, key, value, expires) VALUES (?, ?, ?, ?)
		ON CONFLICT (kind, key) DO UPDATE SET value = excluded.value, expires = excluded.expires`), kind, key, value, expires.Unix())
	if err != nil {
		return fmt.Errorf("shared state: %w", err)
	}
	return nil
}

// Add stores a new entry unless the kind already holds limit live entries; then it
// returns ErrFull. Expired entries of the kind are removed first. The count and the
// insert are not one step, so several processes together can pass the limit by a few.
func (s *Store) Add(ctx context.Context, kind, key, value string, expires time.Time, limit int) error {
	now := s.now().Unix()
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		m := s.kind(kind)
		for k, e := range m {
			if e.expires <= now {
				delete(m, k)
			}
		}
		if len(m) >= limit {
			return ErrFull
		}
		m[key] = entry{value, expires.Unix()}
		return nil
	}
	if _, err := s.db.ExecContext(ctx, s.q(`DELETE FROM shared_state WHERE kind = ? AND expires <= ?`), kind, now); err != nil {
		return fmt.Errorf("shared state: %w", err)
	}
	var n int
	if err := s.db.QueryRowContext(ctx, s.q(`SELECT count(*) FROM shared_state WHERE kind = ?`), kind).Scan(&n); err != nil {
		return fmt.Errorf("shared state: %w", err)
	}
	if n >= limit {
		return ErrFull
	}
	return s.Put(ctx, kind, key, value, expires)
}

// Get returns the live entry under kind and key.
func (s *Store) Get(ctx context.Context, kind, key string) (string, bool, error) {
	now := s.now().Unix()
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		e, ok := s.kind(kind)[key]
		if !ok || e.expires <= now {
			return "", false, nil
		}
		return e.value, true, nil
	}
	var v string
	err := s.db.QueryRowContext(ctx, s.q(`SELECT value FROM shared_state WHERE kind = ? AND key = ? AND expires > ?`), kind, key, now).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("shared state: %w", err)
	}
	return v, true, nil
}

// Take returns the live entry under kind and key and removes it, in one step: of several
// callers, on any process, exactly one gets it.
func (s *Store) Take(ctx context.Context, kind, key string) (string, bool, error) {
	now := s.now().Unix()
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		m := s.kind(kind)
		e, ok := m[key]
		delete(m, key)
		if !ok || e.expires <= now {
			return "", false, nil
		}
		return e.value, true, nil
	}
	var v string
	var expires int64
	err := s.db.QueryRowContext(ctx, s.q(`DELETE FROM shared_state WHERE kind = ? AND key = ? RETURNING value, expires`), kind, key).Scan(&v, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("shared state: %w", err)
	}
	if expires <= now {
		return "", false, nil
	}
	return v, true, nil
}

// Delete removes the entry under kind and key, if there is one.
func (s *Store) Delete(ctx context.Context, kind, key string) error {
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.kind(kind), key)
		return nil
	}
	if _, err := s.db.ExecContext(ctx, s.q(`DELETE FROM shared_state WHERE kind = ? AND key = ?`), kind, key); err != nil {
		return fmt.Errorf("shared state: %w", err)
	}
	return nil
}
