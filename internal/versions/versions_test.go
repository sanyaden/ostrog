package versions

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/testenv"
)

var ctx = context.Background()

func p(s string) *string { return &s }

func sqliteStore(t *testing.T) *Store {
	t.Helper()
	log, err := audit.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	s, err := Open(ctx, log.DB(), false)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func exercise(t *testing.T, s *Store) {
	t.Helper()
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { at = at.Add(time.Minute); return at })
	const obj = "main.web.pages"
	// Scenario: Description edited - the minor number advances.
	v, err := s.Append(ctx, obj, "user:ann", "req-1", []Change{{Field: FieldDescription, New: p("Pages")}})
	if err != nil || v.Number() != "1.1" {
		t.Fatalf("%+v %v", v, err)
	}
	if v, _ = s.Append(ctx, obj, "user:ann", "req-2", []Change{{Field: FieldTagPrefix + "domain", New: p("web")}, {Field: FieldDescription, Old: p("Pages"), New: p("Public pages")}}); v.Number() != "1.2" {
		t.Fatalf("%+v", v)
	}
	// Scenario: Class raised - the major number advances and the request id is kept.
	v, err = s.Append(ctx, obj, "user:ann", "req-3", []Change{{Field: FieldClass, Old: p("public"), New: p("internal")}})
	if err != nil || v.Number() != "2.0" || v.RequestID != "req-3" {
		t.Fatalf("%+v %v", v, err)
	}
	if v, _ = s.Append(ctx, obj, "user:bob", "req-4", []Change{{Field: FieldTagPrefix + "domain", Old: p("web")}}); v.Number() != "2.1" {
		t.Fatalf("%+v", v)
	}
	if v, _ = s.Append(ctx, "main.web.other", "user:bob", "req-5", []Change{{Field: FieldClass, Old: p("public"), New: p("internal")}}); v.Number() != "2.0" {
		t.Fatalf("each object has its own numbers: %+v", v)
	}
	// Scenario: Nothing changed - no version.
	if _, err := s.Append(ctx, obj, "user:ann", "req-6", nil); err == nil {
		t.Fatal("a version without changes was stored")
	}
	list, err := s.List(ctx, obj)
	if err != nil || len(list) != 4 || list[0].Actor != "user:ann" || list[1].Changes[1].Field != FieldDescription || *list[1].Changes[1].Old != "Pages" ||
		!list[0].Time.Equal(time.Date(2026, 12, 1, 10, 1, 0, 0, time.UTC)) || list[3].Changes[0].New != nil {
		t.Fatalf("%+v %v", list, err)
	}
	all, _ := s.After(ctx, 0)
	rest, _ := s.After(ctx, all[2].ID)
	if len(all) != 5 || len(rest) != 2 || rest[0].Number() != "2.1" {
		t.Fatalf("%d %d", len(all), len(rest))
	}
	// Scenario: Compare - every field that differs, once, with both values.
	diff, err := Compare(list, "1.0", "2.1")
	if err != nil || len(diff) != 2 || diff[0].Field != FieldDescription || diff[0].Old != nil || *diff[0].New != "Public pages" ||
		diff[1].Field != FieldClass || *diff[1].Old != "public" || *diff[1].New != "internal" {
		t.Fatalf("a tag added and then removed is no difference: %+v %v", diff, err)
	}
	back, _ := Compare(list, "2.0", "1.1")
	if len(back) != 3 || *back[0].New != "web" {
		t.Fatalf("the order of the two numbers does not matter: %+v", back)
	}
	if same, _ := Compare(list, "1.2", "1.2"); len(same) != 0 {
		t.Fatal("a version does not differ from itself")
	}
	for _, bad := range [][2]string{{"1.0", "9.9"}, {"x", "1.1"}} {
		if _, err := Compare(list, bad[0], bad[1]); err == nil || !strings.Contains(err.Error(), "no version") {
			t.Errorf("%v: %v", bad, err)
		}
	}
}

func TestVersionsInSQLite(t *testing.T) { exercise(t, sqliteStore(t)) }

func TestVersionsInPostgres(t *testing.T) {
	log, err := audit.OpenPostgres(ctx, testenv.PostgresSchema(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	s, err := Open(ctx, log.DB(), true)
	if err != nil {
		t.Fatal(err)
	}
	exercise(t, s)
	// A second process finds the table and changes nothing.
	again, err := Open(ctx, log.DB(), true)
	if err != nil {
		t.Fatal(err)
	}
	if list, _ := again.List(ctx, "main.web.pages"); len(list) != 4 {
		t.Fatalf("%d", len(list))
	}
}

func TestTwoWritersNeverShareANumber(t *testing.T) {
	s := sqliteStore(t)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO object_versions (object, major, minor, at, actor, request_id, changes) VALUES ('a.b.c', 1, 2, 'x', 'x', 'x', '[]')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO object_versions (object, major, minor, at, actor, request_id, changes) VALUES ('a.b.c', 1, 1, 'x', 'x', 'x', '[]')`); err != nil {
		t.Fatal(err)
	}
	// The newest row says 1.1, so the next number would be 1.2, which is taken.
	if _, err := s.Append(ctx, "a.b.c", "user:ann", "r", []Change{{Field: FieldDescription, New: p("x")}}); !errors.Is(err, ErrBusy) {
		t.Fatalf("%v", err)
	}
}

// A table created before versions recorded the requester is brought up to date, and a
// version keeps who asked for its change.
func TestRequesterIsRecordedAndOldTablesAreUpdated(t *testing.T) {
	log, err := audit.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	if _, err := log.DB().ExecContext(ctx, `CREATE TABLE object_versions (id INTEGER PRIMARY KEY AUTOINCREMENT, object TEXT NOT NULL, major INTEGER NOT NULL,
		minor INTEGER NOT NULL, at TEXT NOT NULL, actor TEXT NOT NULL, request_id TEXT NOT NULL, changes TEXT NOT NULL, UNIQUE (object, major, minor))`); err != nil {
		t.Fatal(err)
	}
	if _, err := log.DB().ExecContext(ctx, `INSERT INTO object_versions (object, major, minor, at, actor, request_id, changes) VALUES ('a.b.c', 1, 1, '2026-12-01T10:00:00.000000000Z', 'user:old', 'r0', '[{"field":"description","new":"x"}]')`); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, log.DB(), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, log.DB(), false); err != nil {
		t.Fatalf("opening again changes nothing: %v", err)
	}
	v, err := s.AppendFor(ctx, "a.b.c", "user:owner", "user:reader", "r1", []Change{{Field: FieldDescription, Old: p("x"), New: p("y")}})
	if err != nil || v.Requester != "user:reader" || v.Number() != "1.2" {
		t.Fatalf("%+v %v", v, err)
	}
	list, _ := s.List(ctx, "a.b.c")
	if len(list) != 2 || list[0].Requester != "" || list[1].Requester != "user:reader" || list[1].Actor != "user:owner" {
		t.Fatalf("%+v", list)
	}
}

func TestStoreFailures(t *testing.T) {
	s := sqliteStore(t)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO object_versions (object, major, minor, at, actor, request_id, changes) VALUES ('a.b.c', 1, 1, 'not a time', 'x', 'x', '[]')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(ctx, "a.b.c"); err == nil || !strings.Contains(err.Error(), "stored time") {
		t.Fatalf("%v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE object_versions SET at = '2026-12-01T10:00:00.000000000Z', changes = 'junk'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(ctx, "a.b.c"); err == nil || !strings.Contains(err.Error(), "stored changes") {
		t.Fatalf("%v", err)
	}
	_ = s.db.Close()
	if _, err := s.Append(ctx, "a.b.c", "u", "r", []Change{{Field: FieldDescription}}); err == nil {
		t.Fatal("append on a closed database")
	}
	if _, err := s.List(ctx, "a.b.c"); err == nil {
		t.Fatal("list on a closed database")
	}
	closed, _ := sql.Open("sqlite", ":memory:")
	_ = closed.Close()
	if _, err := Open(ctx, closed, false); err == nil {
		t.Fatal("open on a closed database")
	}
	if _, err := Open(ctx, closed, true); err == nil {
		t.Fatal("open on a closed database")
	}
	if got := (&Store{postgres: true}).q("a = ? AND b = ?"); got != "a = $1 AND b = $2" {
		t.Fatal(got)
	}
}
