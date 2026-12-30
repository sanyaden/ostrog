// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package grants

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/testenv"
)

// two returns two stores over one log, as two processes have them.
func two(t *testing.T, log *audit.Log, record func(context.Context, Event) error) (*Store, *Store) {
	t.Helper()
	a, b := seeded(t, nil), seeded(t, nil)
	for _, s := range []*Store{a, b} {
		if err := s.StoreIn(context.Background(), log.DB(), log.Backend() == "postgres", record); err != nil {
			t.Fatal(err)
		}
	}
	return a, b
}

func exercise(t *testing.T, log *audit.Log) {
	ctx := context.Background()
	var events []Event
	fail := false
	a, b := two(t, log, func(_ context.Context, e Event) error {
		if fail {
			return errors.New("log is down")
		}
		events = append(events, e)
		return nil
	})
	root, lead, rita := user("root"), user("hrlead"), user("rita")
	if err := a.Grant(lead, "main.hr", "user:rita", Select); err != nil {
		t.Fatal(err)
	}
	if b.CanRead(rita, "main.hr.x") {
		t.Fatal("the other process has not looked yet")
	}
	if err := b.Refresh(ctx); err != nil || !b.CanRead(rita, "main.hr.x") {
		t.Fatalf("the other process follows: %v", err)
	}
	// The right to manage is taken away in one process; the other must not act on it.
	if err := a.Revoke(root, "main.hr", "user:hrlead", Manage); err != nil {
		t.Fatal(err)
	}
	if err := b.Grant(lead, "main.hr", "user:eve", Select); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a stale right was used: %v", err)
	}
	n := len(events)
	fail = true
	if err := a.Grant(root, "main.hr", "user:eve", Select); !errors.Is(err, ErrNotRecorded) || a.CanRead(user("eve"), "main.hr.x") {
		t.Fatalf("no record, no change: %v", err)
	}
	fail = false
	if err := a.Revoke(root, "main.hr", "user:eve", Select); err != nil || len(events) != n {
		t.Fatal("taking away what nobody holds is not a change")
	}
	if err := a.TransferOwnership(root, "main.hr", "user:rita"); err != nil {
		t.Fatal(err)
	}
	if !a.MayTransfer(rita, "main.hr") || a.MayTransfer(user("eve"), "main.hr") {
		t.Fatal("the new owner may pass it on")
	}
	// A third process starts with the file and ends where the others are.
	c, _ := two(t, log, nil)
	if c.Owner("main.hr") != "user:rita" || c.MayManage(lead, "main.hr") || !c.CanRead(rita, "main.hr.x") {
		t.Fatal("a new process must start from the stored state")
	}
}

func TestStoredChangesInSQLite(t *testing.T) {
	log, err := audit.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	exercise(t, log)
	// The table cannot be written: the change is refused and nothing is in force.
	s, _ := two(t, log, nil)
	s.changes.ready = false
	if err := s.Grant(user("root"), "main", "user:eve", Select); !errors.Is(err, ErrNoTable) {
		t.Fatal(err)
	}
	if _, err := log.DB().Exec(`DROP TABLE grant_changes`); err != nil {
		t.Fatal(err)
	}
	s.changes.ready = true
	if err := s.Grant(user("root"), "main", "user:eve", Select); !errors.Is(err, ErrNotRecorded) || s.CanRead(user("eve"), "main.x.y") {
		t.Fatal(err)
	}
}

func TestStoredChangesInPostgres(t *testing.T) {
	log, err := audit.OpenPostgres(context.Background(), testenv.PostgresSchema(t))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	exercise(t, log)
}
