// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package grants

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/sanyaden/ostrog/internal/model"
)

// Errors of a change that was allowed but not made. Nothing changed.
var (
	ErrNotRecorded = errors.New("the change could not be recorded or stored; nothing was changed")
	// ErrNoTable says that the table of changes is missing and could not be created.
	ErrNoTable = errors.New("grants cannot be changed here: the table grant_changes does not exist and could not be created; start ostrog once as the role that owns the audit table, then grant the service's role SELECT and INSERT on grant_changes")
)

const (
	opGrant  = "grant"
	opRevoke = "revoke"
	opOwner  = "owner"
)

// change is one accepted change of a grant or an owner. For an owner, Grantee is the new one.
type change struct {
	Op, Securable, Grantee string
	Privilege              Privilege
	// fresh marks the first owner of something just made: nobody's right is checked.
	fresh bool
}

// changes keeps every accepted change in the audit log's database. Rows are only added:
// the state of a process is the grants file with all of them applied in order.
type changes struct {
	db       *sql.DB
	postgres bool
	ready    bool
	last     int64
	record   func(context.Context, Event) error
}

const changeTimeout = 5 * time.Second

// lockKey serialises the inserts of all processes in PostgreSQL, so that a row is never
// committed behind one another process has read already: a missed row could be a revoke.
const lockKey int64 = 0x6f7374726f670002

// StoreIn makes the store keep its changes in db, the audit log's database, and applies
// those already there. record writes the audit record of a change before it is made; when
// it fails, the change is refused. A role that may not create the table leaves the
// service with the grants of its file, and every change is refused.
func (s *Store) StoreIn(ctx context.Context, db *sql.DB, postgres bool, record func(context.Context, Event) error) error {
	c := &changes{db: db, postgres: postgres, record: record}
	id := "id INTEGER PRIMARY KEY AUTOINCREMENT"
	exists := `SELECT count(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'grant_changes'`
	if postgres {
		id = "id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY"
		exists = `SELECT to_regclass('grant_changes') IS NOT NULL`
	}
	if err := db.QueryRowContext(ctx, exists).Scan(&c.ready); err != nil {
		return err
	}
	if !c.ready {
		_, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS grant_changes (`+id+`, at TEXT NOT NULL, actor TEXT NOT NULL,
			op TEXT NOT NULL, securable TEXT NOT NULL, grantee TEXT NOT NULL, privilege TEXT NOT NULL DEFAULT '')`)
		c.ready = err == nil
	}
	s.changeMu.Lock()
	s.changes = c
	s.changeMu.Unlock()
	return s.Refresh(ctx)
}

// Refresh applies the changes stored since the last call, by this process or another.
func (s *Store) Refresh(ctx context.Context) error {
	s.changeMu.Lock()
	defer s.changeMu.Unlock()
	return s.refresh(ctx)
}

func (s *Store) refresh(ctx context.Context) error {
	c := s.changes
	if c == nil || !c.ready {
		return nil
	}
	stmt := `SELECT id, op, securable, grantee, privilege FROM grant_changes WHERE id > ? ORDER BY id`
	if c.postgres {
		stmt = strings.Replace(stmt, "?", "$1", 1)
	}
	rows, err := c.db.QueryContext(ctx, stmt, c.last)
	if err != nil {
		return fmt.Errorf("stored grants: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var list []change
	last := c.last
	for rows.Next() {
		var x change
		if err := rows.Scan(&last, &x.Op, &x.Securable, &x.Grantee, &x.Privilege); err != nil {
			return fmt.Errorf("stored grants: %w", err)
		}
		list = append(list, x)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("stored grants: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range list {
		s.applyLocked(x)
	}
	c.last = last
	return nil
}

func (s *Store) applyLocked(c change) {
	switch c.Op {
	case opGrant:
		s.setLocked(c.Securable, c.Grantee, c.Privilege)
	case opRevoke:
		s.unsetLocked(c.Securable, c.Grantee, c.Privilege)
	case opOwner:
		s.owners[c.Securable] = c.Grantee
	}
}

// change makes one change on behalf of by: allowed, then on record, then stored, then in
// force. A change that would alter nothing is not a change.
func (s *Store) change(by model.Principal, c change) error {
	ctx, cancel := context.WithTimeout(context.Background(), changeTimeout)
	defer cancel()
	s.changeMu.Lock()
	defer s.changeMu.Unlock()
	// Another process may have taken away the right to make this change.
	if err := s.refresh(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrNotRecorded, err)
	}
	s.mu.RLock()
	allowed := s.hasLocked(by, Manage, c.Securable)
	held := s.grants[c.Securable][c.Grantee][c.Privilege]
	old := s.owners[c.Securable]
	if c.Op == opOwner {
		allowed = s.mayTransferLocked(by, c.Securable) || (c.fresh && old == "")
	}
	s.mu.RUnlock()
	if !allowed {
		return ErrForbidden
	}
	e := Event{Actor: by.Ref(), Object: c.Securable, Detail: c.Grantee + " " + string(c.Privilege)}
	same := false
	switch c.Op {
	case opGrant:
		e.Action, same = "grant.create", held
	case opRevoke:
		e.Action, same = "grant.revoke", !held
	case opOwner:
		e.Action, e.Detail, same = "ownership.transfer", old+" -> "+c.Grantee, old == c.Grantee
	}
	if same {
		return nil
	}
	if s.changes != nil {
		if !s.changes.ready {
			return ErrNoTable
		}
		if s.changes.record != nil {
			if err := s.changes.record(ctx, e); err != nil {
				return fmt.Errorf("%w: %w", ErrNotRecorded, err)
			}
		}
		if err := s.changes.add(ctx, by.Ref(), c); err != nil {
			if s.changes.record != nil {
				// The record above says the change was made; this one says it was not.
				e.Action, e.Detail = "grant.not_stored", e.Action+": "+e.Detail
				_ = s.changes.record(context.WithoutCancel(ctx), e)
			}
			return fmt.Errorf("%w: %w", ErrNotRecorded, err)
		}
	}
	s.mu.Lock()
	s.applyLocked(c)
	s.mu.Unlock()
	if s.changes == nil {
		s.onEvent(e)
	}
	return nil
}

func (c *changes) add(ctx context.Context, actor string, x change) error {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt := `INSERT INTO grant_changes (at, actor, op, securable, grantee, privilege) VALUES (?, ?, ?, ?, ?, ?)`
	if c.postgres {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKey); err != nil {
			return err
		}
		for i := 1; i <= 6; i++ {
			stmt = strings.Replace(stmt, "?", "$"+strconv.Itoa(i), 1)
		}
	}
	if _, err := tx.ExecContext(ctx, stmt, time.Now().UTC().Format(time.RFC3339Nano), actor, x.Op, x.Securable, x.Grantee, string(x.Privilege)); err != nil {
		return err
	}
	return tx.Commit()
}
