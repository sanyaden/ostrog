package storozhovyi

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/testenv"
)

// clock gives every record its own, known time.
type clock struct{ t time.Time }

func (c *clock) at(t time.Time) { c.t = t }
func (c *clock) now() time.Time { return c.t }

// write appends the events to a real audit log, each at its own time.
func write(t *testing.T, l *audit.Log, events []Event) {
	t.Helper()
	c := &clock{}
	l.SetClock(c.now)
	for _, e := range events {
		c.at(e.Time)
		rec := audit.Record{Actor: e.Actor, OnBehalfOf: e.OnBehalfOf, Action: e.Action, Object: e.Object, Decision: e.Decision,
			Policies: []string{"p1"}, RequestID: "secret-request-id", Details: []byte(`{"query":"select secret"}`)}
		if err := l.Write(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
}

// journal is a week and a half of a small organisation, oldest first.
func journal() []Event {
	var events []Event
	events = append(events, ev(7*24+30, "user:alice", "gateway.SelectFromColumns", "main.sales.orders", "allow"))
	events = append(events, repeat(2, ev(7*24+20, "user:dave", "gateway.SelectFromColumns", "main.hr.salaries", "deny"))...)
	events = append(events, repeat(6, ev(100, "user:alice", "gateway.SelectFromColumns", "main.sales.orders", "allow"))...)
	agent := ev(90, "sp:research-agent", "mcp.query", "main.sales.orders", "allow")
	agent.OnBehalfOf = "user:bob"
	events = append(events, repeat(3, agent)...)
	events = append(events, repeat(12, ev(80, "user:dave", "gateway.SelectFromColumns", "main.hr.salaries", "deny"))...)
	events = append(events, repeat(2, ev(70, "token-sha256:0011223344556677", "guard.refuse", "main.hr.salaries", "deny"))...)
	events = append(events, ev(60, "token-sha256:0011223344556677", "catalog.GET", "main.sales.orders", "forward"))
	events = append(events, ev(50, "anonymous", "audit.modify_attempt", "", "deny"))
	return events
}

func check(t *testing.T, r Report) {
	t.Helper()
	if r.Records != 25 || r.RecordsBefore != 3 || r.Actors != 5 || r.Objects != 2 {
		t.Fatalf("records %d, before %d, actors %d, objects %d", r.Records, r.RecordsBefore, r.Actors, r.Objects)
	}
	if a := r.Access[0]; a.Actor != "user:dave" || a.Object != "main.hr.salaries" || a.Denied != 12 {
		t.Fatalf("busiest path: %+v", a)
	}
	if a := r.Access[2]; a.Actor != "sp:research-agent" || a.OnBehalfOf != "user:bob" || a.Way != WayMCP || a.Allowed != 3 {
		t.Fatalf("the agent's path: %+v", r.Access)
	}
	if len(r.AroundTheGateway) != 1 || r.AroundTheGateway[0].Count != 2 {
		t.Fatalf("around the gateway: %+v", r.AroundTheGateway)
	}
	if len(r.Attempts) != 1 || r.Attempts[0].Action != "audit.modify_attempt" {
		t.Fatalf("attempts: %+v", r.Attempts)
	}
	if len(r.RefusalsGrew) != 1 || r.RefusalsGrew[0] != (GrowthRow{Actor: "user:dave", Before: 2, Now: 12}) {
		t.Fatalf("refusals grew: %+v", r.RefusalsGrew)
	}
	if r.NewActors.Total != 3 {
		t.Fatalf("new actors: %+v", r.NewActors)
	}
}

// Scenario: the report is built from a log the service itself wrote, while the service
// still has it open, and the log is the same afterwards.
func TestReportFromALiveSQLiteLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	l, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	write(t, l, journal())
	head, err := l.Verify(ctx)
	if err != nil || head.FirstBroken != 0 {
		t.Fatalf("verify: %+v %v", head, err)
	}

	r, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	rep, err := Build(ctx, r, Options{To: week})
	if err != nil {
		t.Fatal(err)
	}
	check(t, rep)

	// The service goes on writing while the reader is open, and the chain is intact.
	l.SetClock(time.Now)
	if err := l.Write(ctx, audit.Record{Actor: "user:alice", Action: "mcp.query"}); err != nil {
		t.Fatalf("the service must still be able to write: %v", err)
	}
	after, err := l.Verify(ctx)
	if err != nil || after.FirstBroken != 0 || after.Head.Count != head.Head.Count+1 {
		t.Fatalf("the log after the report: %+v %v", after, err)
	}
}

// The reader's own connection cannot change the log, whatever statement it is given.
func TestSQLiteReaderCannotWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	l, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	write(t, l, journal()[:2])
	_ = l.Close()

	r, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	for _, stmt := range []string{
		`INSERT INTO audit(ts, actor, action, prev_hash, hash) VALUES('x','x','x','x','x')`,
		`CREATE TABLE scratch(x)`,
		`DROP TABLE audit`,
	} {
		if _, err := r.db.ExecContext(ctx, stmt); err == nil {
			t.Fatalf("the reader's connection ran %q", stmt)
		}
	}
	var n int
	if err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM audit`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("the log is as it was: %d %v", n, err)
	}
}

func TestOpenSQLiteNeverCreatesAFile(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "none.db")
	if _, err := OpenSQLite(missing); err == nil {
		t.Fatal("a missing file is an error")
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the reader created the file")
	}
	if _, err := OpenSQLite(""); err == nil {
		t.Fatal("an empty path is an error")
	}
	if _, err := OpenSQLite(dir); err == nil {
		t.Fatal("a directory is an error")
	}
	// A file that is not an audit log: the error comes at the first read.
	other := filepath.Join(dir, "other.db")
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := OpenSQLite(other)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if _, err := Build(ctx, r, Options{To: week}); err == nil {
		t.Fatal("a file without an audit table is an error")
	}
}

// A week larger than one page is read whole, in order, exactly once.
func TestEventsAreReadPageByPage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	l, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	write(t, l, repeat(23, ev(5, "user:alice", "mcp.query", "o", "allow")))

	r, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	for _, page := range []int{1, 7, 23, 24} {
		r.page = page
		var seqs []int64
		err := r.Events(ctx, week.Add(-7*24*time.Hour), week, func(e Event) error {
			seqs = append(seqs, e.Seq)
			if !e.Time.Equal(at(5)) || e.Actor != "user:alice" || e.Action != "mcp.query" || e.Object != "o" || e.Decision != "allow" {
				t.Fatalf("event: %+v", e)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(seqs) != 23 {
			t.Fatalf("page size %d: %d records", page, len(seqs))
		}
		for i, s := range seqs {
			if s != int64(i+1) {
				t.Fatalf("page size %d: record %d came at place %d", page, s, i)
			}
		}
	}

	stop := errors.New("stop")
	n := 0
	if err := r.Events(ctx, time.Time{}, week, func(Event) error { n++; return stop }); !errors.Is(err, stop) || n != 1 {
		t.Fatalf("the callback's error stops the read: %v after %d", err, n)
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if err := r.Events(gone, time.Time{}, week, func(Event) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled read says so: %v", err)
	}
}

func TestMalformedTimeIsReported(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TABLE audit (seq INTEGER PRIMARY KEY, ts TEXT, actor TEXT, on_behalf_of TEXT, action TEXT, object TEXT, decision TEXT)`,
		`INSERT INTO audit VALUES (1, '2026-12-20 not a time', 'a', '', 'x', '', '')`,
	} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()
	r, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if _, err := Build(ctx, r, Options{To: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), Days: 60}); err == nil || !strings.Contains(err.Error(), "record 1") {
		t.Fatalf("a record whose time does not parse is named: %v", err)
	}
}

// Scenario: the log lives in PostgreSQL and the watchman has a role that may only SELECT.
func TestReportFromPostgresAsAReadOnlyRole(t *testing.T) {
	ownerDSN := testenv.PostgresSchema(t)
	l, err := audit.OpenPostgres(ctx, ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	write(t, l, journal())

	u, _ := url.Parse(ownerDSN)
	schema := u.Query().Get("search_path")
	role := "watch_" + strings.TrimPrefix(schema, "ostrog_test_")
	for _, stmt := range []string{
		`CREATE ROLE ` + role + ` LOGIN PASSWORD 'watch-pass-for-tests'`,
		`GRANT USAGE ON SCHEMA ` + schema + ` TO ` + role,
		`GRANT SELECT ON ` + schema + `.audit TO ` + role,
	} {
		if _, err := l.DB().ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = l.DB().ExecContext(ctx, `DROP OWNED BY `+role)
		_, _ = l.DB().ExecContext(ctx, `DROP ROLE `+role)
	})
	u.User = url.UserPassword(role, "watch-pass-for-tests")

	r, err := OpenPostgres(u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	r.page = 4
	rep, err := Build(ctx, r, Options{To: week})
	if err != nil {
		t.Fatal(err)
	}
	check(t, rep)

	// The role cannot write, and the reader's own transactions are read-only as well:
	// the server refuses a write there even for a role that could make one.
	for _, stmt := range []string{
		`INSERT INTO audit(seq, ts, actor, action, prev_hash, hash) VALUES (999, 'x', 'x', 'x', 'x', 'x')`,
		`UPDATE audit SET actor = 'user:z'`,
		`DELETE FROM audit`,
		`CREATE TABLE scratch(x int)`,
	} {
		if _, err := r.db.ExecContext(ctx, stmt); err == nil {
			t.Errorf("the watchman's role must not be able to run: %s", stmt)
		}
	}
	asOwner, err := OpenPostgres(ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = asOwner.Close() }()
	tx, err := asOwner.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: asOwner.postgres})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE scratch(x int)`); err == nil {
		t.Fatal("a read-only transaction created a table")
	}
	_ = tx.Rollback()

	res, err := l.Verify(ctx)
	if err != nil || res.FirstBroken != 0 || res.Head.Count != int64(len(journal())) {
		t.Fatalf("the log after the report: %+v %v", res, err)
	}
}

func TestPostgresErrorsKeepTheConnectionStringOut(t *testing.T) {
	if _, err := OpenPostgres("  "); err == nil {
		t.Fatal("an empty connection string is an error")
	}
	const secret = "s3cret-pass"
	// Nothing listens on port 1: the read fails, and the error must not repeat the password.
	r, err := OpenPostgres("postgres://ostrog:" + secret + "@127.0.0.1:1/none?sslmode=disable&connect_timeout=2")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	_, err = Build(ctx, r, Options{To: week})
	if err == nil || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("error: %v", err)
	}
	// A malformed connection string fails at the first read, again without repeating it.
	bad, err := OpenPostgres("postgres://u:" + secret + "@host:notaport/db")
	if err == nil {
		defer func() { _ = bad.Close() }()
		_, err = Build(ctx, bad, Options{To: week})
	}
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("a malformed connection string is refused without repeating it: %v", err)
	}
}
