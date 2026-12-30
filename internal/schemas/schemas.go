// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

// Package schemas keeps what people set about a schema at run time: its description and
// the data class its new objects take. The rows live beside the audit log and win over
// the configuration files.
package schemas

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Schema is what is stored about one schema.
type Schema struct {
	Name        string    `json:"name"` // catalog.schema
	Description string    `json:"description,omitempty"`
	DataClass   string    `json:"data_class,omitempty"` // "" leaves the file's default
	Changed     time.Time `json:"changed"`
	ChangedBy   string    `json:"changed_by"`
}

// ErrNoTable says that the table is missing and could not be created.
var ErrNoTable = errors.New("schemas cannot be changed here: the table schema_settings does not exist and could not be created; start ostrog once as the role that owns the audit table, then grant the service's role SELECT, INSERT and UPDATE on schema_settings")

// Store reads and writes the rows. It is safe for concurrent use, and by several processes.
type Store struct {
	db       *sql.DB
	postgres bool
	ready    bool
}

// Open prepares the table in db, the audit log's database. A role that may not create it
// leaves the service with what its files say.
func Open(ctx context.Context, db *sql.DB, postgres bool) (*Store, error) {
	s := &Store{db: db, postgres: postgres}
	exists := `SELECT count(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'schema_settings'`
	if postgres {
		exists = `SELECT to_regclass('schema_settings') IS NOT NULL`
	}
	if err := db.QueryRowContext(ctx, exists).Scan(&s.ready); err != nil {
		return nil, fmt.Errorf("schemas: %w", err)
	}
	if !s.ready {
		_, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_settings (name TEXT PRIMARY KEY, description TEXT NOT NULL DEFAULT '', data_class TEXT NOT NULL DEFAULT '', changed TEXT NOT NULL, changed_by TEXT NOT NULL)`)
		s.ready = err == nil
	}
	return s, nil
}

// Ready reports whether changes can be stored.
func (s *Store) Ready() bool { return s.ready }

// List returns every stored schema, sorted by name.
func (s *Store) List(ctx context.Context) ([]Schema, error) {
	if !s.ready {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT name, description, data_class, changed, changed_by FROM schema_settings ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("schemas: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Schema
	for rows.Next() {
		var x Schema
		var at string
		if err := rows.Scan(&x.Name, &x.Description, &x.DataClass, &at, &x.ChangedBy); err != nil {
			return nil, fmt.Errorf("schemas: %w", err)
		}
		if x.Changed, err = time.Parse(time.RFC3339Nano, at); err != nil {
			return nil, fmt.Errorf("schemas: stored time of %s: %w", x.Name, err)
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// Put stores x, replacing what was there.
func (s *Store) Put(ctx context.Context, x Schema) error {
	if !s.ready {
		return ErrNoTable
	}
	stmt := `INSERT INTO schema_settings (name, description, data_class, changed, changed_by) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (name) DO UPDATE SET description = excluded.description, data_class = excluded.data_class, changed = excluded.changed, changed_by = excluded.changed_by`
	if s.postgres {
		for i := 1; i <= 5; i++ {
			stmt = strings.Replace(stmt, "?", "$"+strconv.Itoa(i), 1)
		}
	}
	if _, err := s.db.ExecContext(ctx, stmt, x.Name, x.Description, x.DataClass, x.Changed.UTC().Format(time.RFC3339Nano), x.ChangedBy); err != nil {
		return fmt.Errorf("schemas: %w", err)
	}
	return nil
}
