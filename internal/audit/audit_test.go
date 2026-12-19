package audit

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/testenv"
)

// usePostgres switches open to PostgreSQL. TestPostgres sets it and runs the same tests again.
var usePostgres bool

func open(t *testing.T) *Log {
	t.Helper()
	if usePostgres {
		return openPostgres(t, newSchema(t))
	}
	l, err := Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

var ctx = context.Background()

// Scenario: Agent call.
func TestAgentCallRecordsAgentAndUser(t *testing.T) {
	l := open(t)
	rec, err := l.Append(ctx, Record{Actor: "sp:agent", OnBehalfOf: "user:bob", Action: "mcp.query", Object: "main.sales.orders",
		Decision: "allow", Policies: []string{"sales-by-region", "mask-email"}, RequestID: "sess-1", Details: json.RawMessage(`{"rows":3}`)})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Seq != 1 || rec.PrevHash != Genesis || len(rec.Hash) != 64 || rec.Time.IsZero() {
		t.Fatalf("stored record: %+v", rec)
	}
	got, err := l.Query(ctx, Filter{Actor: "sp:agent"})
	if err != nil || len(got) != 1 {
		t.Fatalf("query: %v %v", got, err)
	}
	g := got[0]
	if g.Actor != "sp:agent" || g.OnBehalfOf != "user:bob" || g.Decision != "allow" || g.RequestID != "sess-1" ||
		len(g.Policies) != 2 || g.Policies[1] != "mask-email" || string(g.Details) != `{"rows":3}` || g.Hash != rec.Hash {
		t.Fatalf("one record must name both the agent and the user: %+v", g)
	}
}

// Scenario: Attempt to change a record (the storage side: triggers refuse it).
func TestRecordsCannotBeChangedThroughStorage(t *testing.T) {
	l := open(t)
	_, _ = l.Append(ctx, Record{Actor: "user:a", Action: "x"})
	if _, err := l.DB().Exec(`UPDATE audit SET actor = 'user:b'`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("update must be refused, got %v", err)
	}
	if _, err := l.DB().Exec(`DELETE FROM audit`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("delete must be refused, got %v", err)
	}
}

func tamper(t *testing.T, l *Log, stmt string, args ...any) {
	t.Helper()
	drops := []string{`DROP TRIGGER audit_no_update`, `DROP TRIGGER audit_no_delete`}
	if l.postgres {
		drops = []string{`DROP TRIGGER audit_no_change ON audit`}
	}
	for _, s := range append(drops, stmt) {
		a := args
		if s != stmt {
			a = nil
		}
		if _, err := l.DB().Exec(s, a...); err != nil {
			t.Fatal(err)
		}
	}
}

// Scenario: Records changed in storage.
func TestChainVerificationFindsFirstBrokenRecord(t *testing.T) {
	l := open(t)
	for i := 0; i < 5; i++ {
		if err := l.Write(ctx, Record{Actor: "user:a", Action: "read", Object: "t"}); err != nil {
			t.Fatal(err)
		}
	}
	res, err := l.Verify(ctx)
	if err != nil || res.FirstBroken != 0 || res.Head.Count != 5 || res.Head.Seq != 5 {
		t.Fatalf("intact chain: %+v %v", res, err)
	}
	tamper(t, l, `UPDATE audit SET decision = 'allow' WHERE seq = 3`)
	res, _ = l.Verify(ctx)
	if res.FirstBroken != 3 {
		t.Fatalf("want first broken record 3, got %d", res.FirstBroken)
	}
}

func TestVerificationFindsRemovedAndMalformedRecords(t *testing.T) {
	l := open(t)
	for i := 0; i < 4; i++ {
		_ = l.Write(ctx, Record{Actor: "user:a", Action: "read"})
	}
	tamper(t, l, `DELETE FROM audit WHERE seq = 2`)
	if res, _ := l.Verify(ctx); res.FirstBroken != 3 {
		t.Fatalf("a removed record must break the chain at its successor, got %d", res.FirstBroken)
	}

	l2 := open(t)
	for i := 0; i < 3; i++ {
		_ = l2.Write(ctx, Record{Actor: "user:a", Action: "read"})
	}
	tamper(t, l2, `UPDATE audit SET policies = 'not json' WHERE seq = 2`)
	if res, _ := l2.Verify(ctx); res.FirstBroken != 2 {
		t.Fatalf("a malformed record must be reported, got %d", res.FirstBroken)
	}

	l3 := open(t)
	for i := 0; i < 3; i++ {
		_ = l3.Write(ctx, Record{Actor: "user:a", Action: "read"})
	}
	before, _ := l3.Verify(ctx)
	tamper(t, l3, `DELETE FROM audit WHERE seq = 3`)
	after, _ := l3.Verify(ctx)
	if after.FirstBroken != 0 || after.Head == before.Head {
		t.Fatalf("cutting the tail leaves a valid chain but must change the head: %+v vs %+v", before.Head, after.Head)
	}
}

// Scenario: All calls of one agent in a day.
func TestAllCallsOfOneAgentInADay(t *testing.T) {
	l := open(t)
	now := time.Date(2026, 3, 1, 23, 59, 59, 0, time.UTC)
	l.SetClock(func() time.Time { return now })
	_ = l.Write(ctx, Record{Actor: "sp:agent", Action: "mcp.search_assets"})
	now = time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC) // a whole second: no fractional digits in RFC 3339
	_ = l.Write(ctx, Record{Actor: "sp:agent", Action: "mcp.get_asset", Decision: "deny"})
	now = time.Date(2026, 3, 2, 0, 0, 0, 500_000_000, time.UTC)
	_ = l.Write(ctx, Record{Actor: "sp:agent", Action: "mcp.query"})
	_ = l.Write(ctx, Record{Actor: "sp:other", Action: "mcp.query"})
	now = time.Date(2026, 3, 2, 23, 59, 59, 999_999_999, time.UTC)
	_ = l.Write(ctx, Record{Actor: "sp:agent", Action: "mcp.query", OnBehalfOf: "user:bob", Object: "o", RequestID: "s9"})
	now = time.Date(2026, 3, 3, 0, 0, 0, 0, time.UTC)
	_ = l.Write(ctx, Record{Actor: "sp:agent", Action: "mcp.query"})

	day := time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC)
	got, err := l.Query(ctx, Filter{Actor: "sp:agent", From: day, To: day.Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("want the 3 calls of that day, got %d: %+v", len(got), got)
	}
	for i := 1; i < len(got); i++ {
		if got[i].Time.Before(got[i-1].Time) || got[i].Seq <= got[i-1].Seq {
			t.Fatal("records must come in time order")
		}
	}
	for name, f := range map[string]Filter{
		"decision":   {Decision: "deny"},
		"action":     {Action: "mcp.get_asset"},
		"user":       {OnBehalfOf: "user:bob"},
		"object":     {Object: "o"},
		"request id": {RequestID: "s9"},
	} {
		if got, _ := l.Query(ctx, f); len(got) != 1 {
			t.Errorf("filter by %s returned %d records", name, len(got))
		}
	}
	if got, _ := l.Query(ctx, Filter{Limit: 2}); len(got) != 2 {
		t.Fatal("limit")
	}
	if got, _ := l.Query(ctx, Filter{Limit: MaxLimit * 10}); len(got) != 6 {
		t.Fatal("an oversized limit is capped, not refused")
	}
}

func TestInvalidRecordsAreRefused(t *testing.T) {
	l := open(t)
	bad := []Record{
		{Action: "x"},
		{Actor: "a"},
		{Actor: strings.Repeat("a", maxField+1), Action: "x"},
		{Actor: "a", Action: "x", Object: strings.Repeat("o", maxField+1)},
		{Actor: "a", Action: "x", Details: json.RawMessage(`{broken`)},
		{Actor: "a", Action: "x", Details: json.RawMessage(`"` + strings.Repeat("d", maxDetails) + `"`)},
	}
	for i, r := range bad {
		if err := l.Write(ctx, r); err == nil {
			t.Errorf("bad record %d accepted", i)
		}
	}
	if res, _ := l.Verify(ctx); res.Head.Count != 0 || res.Head.Hash != Genesis {
		t.Fatalf("refused records must not be stored: %+v", res)
	}
}

// Fields that contain separators must not let two different records share a hash.
func TestHashIsUnambiguous(t *testing.T) {
	a := Record{PrevHash: Genesis, Actor: "a\x1fb", Action: "c"}
	b := Record{PrevHash: Genesis, Actor: "a", OnBehalfOf: "b", Action: "c"}
	c := Record{PrevHash: Genesis, Actor: "a", Action: "c", Policies: []string{"x,y"}}
	d := Record{PrevHash: Genesis, Actor: "a", Action: "c", Policies: []string{"x", "y"}}
	if hashOf(a) == hashOf(b) || hashOf(c) == hashOf(d) {
		t.Fatal("different records share a hash")
	}
}

func TestConcurrentAppendsKeepTheChainIntact(t *testing.T) {
	l := open(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				if err := l.Write(ctx, Record{Actor: "user:a", Action: "read"}); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	res, err := l.Verify(ctx)
	if err != nil || res.FirstBroken != 0 || res.Head.Count != 200 {
		t.Fatalf("chain after concurrent writes: %+v %v", res, err)
	}
}

func TestLogSurvivesReopenAndIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	first, _ := l.Append(ctx, Record{Actor: "user:a", Action: "x"})
	_ = l.Close()
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the log file must be readable by its owner only, mode %v %v", info.Mode().Perm(), err)
	}
	l, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	second, _ := l.Append(ctx, Record{Actor: "user:a", Action: "y"})
	if second.Seq != 2 || second.PrevHash != first.Hash {
		t.Fatal("the chain must continue across restarts")
	}
	if res, _ := l.Verify(ctx); res.FirstBroken != 0 || res.Head.Count != 2 {
		t.Fatalf("verify after reopen: %+v", res)
	}
}

func TestOpenErrors(t *testing.T) {
	if _, err := Open(""); err == nil {
		t.Fatal("empty path accepted")
	}
	if _, err := Open(filepath.Join(t.TempDir(), "missing", "dir", "audit.db")); err == nil {
		t.Fatal("unreachable path accepted")
	}
	l, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Write(ctx, Record{Actor: "a", Action: "x"}); err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	if err := l.Write(ctx, Record{Actor: "a", Action: "x"}); err == nil {
		t.Fatal("writing to a closed log must fail")
	}
	if _, err := l.Query(ctx, Filter{}); err == nil {
		t.Fatal("querying a closed log must fail")
	}
	if _, err := l.Verify(ctx); err == nil {
		t.Fatal("verifying a closed log must fail")
	}
}

// ---- PostgreSQL ----

// newSchema returns a connection URL for an empty schema of the scratch database, or
// skips the test when no database is configured.
func newSchema(t *testing.T) string { return testenv.PostgresSchema(t) }

func openPostgres(t *testing.T, dsn string) *Log {
	t.Helper()
	l, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// TestPostgres runs the storage-independent tests again on PostgreSQL, then the ones
// that only make sense there.
func TestPostgres(t *testing.T) {
	newSchema(t) // skips without a database
	usePostgres = true
	defer func() { usePostgres = false }()
	for _, tc := range []struct {
		name string
		f    func(*testing.T)
	}{
		{"AgentCall", TestAgentCallRecordsAgentAndUser},
		{"NoChangeThroughStorage", TestRecordsCannotBeChangedThroughStorage},
		{"FirstBrokenRecord", TestChainVerificationFindsFirstBrokenRecord},
		{"RemovedAndMalformed", TestVerificationFindsRemovedAndMalformedRecords},
		{"OneAgentInADay", TestAllCallsOfOneAgentInADay},
		{"InvalidRecords", TestInvalidRecordsAreRefused},
		{"ConcurrentAppends", TestConcurrentAppendsKeepTheChainIntact},
		{"Observe", TestObserveSeesEveryAppend},
		{"SeveralProcesses", testSeveralProcessesShareOneChain},
		{"Truncate", testTruncateIsRefused},
		{"RolledBackAppendLeavesNoGap", testRolledBackAppendLeavesNoGap},
		{"LeastPrivilegeRole", testServiceRoleCanOnlyAppendAndRead},
	} {
		t.Run(tc.name, tc.f)
	}
}

// Several ostrog processes write to one log: every record lands in one gapless chain,
// and a process that starts later continues it.
func testSeveralProcessesShareOneChain(t *testing.T) {
	dsn := newSchema(t)
	const procs, each = 4, 40
	logs := make([]*Log, procs)
	var open sync.WaitGroup
	for i := range logs { // all start at once: schema creation must not race
		open.Add(1)
		go func(i int) {
			defer open.Done()
			l, err := OpenPostgres(ctx, dsn)
			if err != nil {
				t.Error(err)
				return
			}
			logs[i] = l
		}(i)
	}
	open.Wait()
	if t.Failed() {
		t.FailNow()
	}
	var wg sync.WaitGroup
	for i, l := range logs {
		t.Cleanup(func() { _ = l.Close() })
		wg.Add(1)
		go func(i int, l *Log) {
			defer wg.Done()
			for j := 0; j < each; j++ {
				if err := l.Write(ctx, Record{Actor: "sp:proc-" + string(rune('a'+i)), Action: "gateway.read"}); err != nil {
					t.Error(err)
				}
			}
		}(i, l)
	}
	wg.Wait()
	res, err := logs[0].Verify(ctx)
	if err != nil || res.FirstBroken != 0 || res.Head.Count != procs*each || res.Head.Seq != procs*each {
		t.Fatalf("one gapless chain expected: %+v %v", res, err)
	}
	late := openPostgres(t, dsn)
	rec, err := late.Append(ctx, Record{Actor: "sp:late", Action: "gateway.read"})
	if err != nil || rec.Seq != procs*each+1 || rec.PrevHash != res.Head.Hash {
		t.Fatalf("a later process must continue the chain: %+v %v", rec, err)
	}
	for i := 0; i < procs; i++ {
		got, _ := late.Query(ctx, Filter{Actor: "sp:proc-" + string(rune('a'+i))})
		if len(got) != each {
			t.Errorf("process %d: %d records, want %d", i, len(got), each)
		}
	}
}

func testTruncateIsRefused(t *testing.T) {
	l := open(t)
	_ = l.Write(ctx, Record{Actor: "user:a", Action: "x"})
	if _, err := l.DB().Exec(`TRUNCATE audit`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("truncate must be refused, got %v", err)
	}
	if res, _ := l.Verify(ctx); res.Head.Count != 1 {
		t.Fatalf("the record must still be there: %+v", res)
	}
}

// A database sequence would skip a number when an append fails half way; the log must not.
func testRolledBackAppendLeavesNoGap(t *testing.T) {
	l := open(t)
	_ = l.Write(ctx, Record{Actor: "user:a", Action: "x"})
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := l.Write(cancelled, Record{Actor: "user:a", Action: "x"}); err == nil {
		t.Fatal("an append with a cancelled context must fail")
	}
	rec, err := l.Append(ctx, Record{Actor: "user:a", Action: "x"})
	if err != nil || rec.Seq != 2 {
		t.Fatalf("the next record must be number 2: %+v %v", rec, err)
	}
	if res, _ := l.Verify(ctx); res.FirstBroken != 0 || res.Head.Count != 2 {
		t.Fatalf("chain: %+v", res)
	}
}

func TestOpenPostgresErrors(t *testing.T) {
	if _, err := OpenPostgres(ctx, "  "); err == nil {
		t.Fatal("an empty connection string must be refused")
	}
	// Nothing listens on port 1. The error must not repeat the password.
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for _, dsn := range []string{
		"postgres://ostrog:s3cr3t-pass@127.0.0.1:1/audit?sslmode=disable&connect_timeout=2",
		"host=127.0.0.1 port=1 user=ostrog password=s3cr3t-pass dbname=audit sslmode=disable connect_timeout=2",
	} {
		_, err := OpenPostgres(short, dsn)
		if err == nil {
			t.Fatal("an unreachable server must be an error")
		}
		if strings.Contains(err.Error(), "s3cr3t-pass") {
			t.Fatalf("the error leaks the password: %v", err)
		}
	}
}

func TestRedactDSN(t *testing.T) {
	dsn := "postgres://u:p%40ss@db:5432/audit"
	for in, want := range map[string]string{
		"cannot connect to " + dsn:      "cannot connect to [connection string]",
		"auth failed (password p@ss)":   "auth failed (password [password])",
		"auth failed (password p%40ss)": "auth failed (password [password])",
		"nothing secret here":           "nothing secret here",
	} {
		if got := redactDSN(in, dsn); got != want {
			t.Errorf("redactDSN(%q) = %q, want %q", in, got, want)
		}
	}
	if got := redactDSN("bad password=hunter22 given", "host=db password=hunter22"); strings.Contains(got, "hunter22") {
		t.Errorf("key=value password leaked: %q", got)
	}
}

func TestPlaceholdersAreRebound(t *testing.T) {
	stmt := "SELECT 1 FROM audit WHERE actor = ? AND ts >= ? LIMIT ?"
	if got := (&Log{}).q(stmt); got != stmt {
		t.Fatalf("SQLite statements stay as they are: %q", got)
	}
	if got := (&Log{postgres: true}).q(stmt); got != "SELECT 1 FROM audit WHERE actor = $1 AND ts >= $2 LIMIT $3" {
		t.Fatalf("got %q", got)
	}
}

func TestObserveSeesEveryAppend(t *testing.T) {
	l := open(t)
	type seen struct {
		action string
		seq    int64
		failed bool
		took   time.Duration
	}
	var got []seen
	l.Observe(func(r Record, took time.Duration, err error) {
		got = append(got, seen{r.Action, r.Seq, err != nil, took})
	})
	_ = l.Write(ctx, Record{Actor: "user:a", Action: "gateway.read", Decision: "allow"})
	_ = l.Write(ctx, Record{Action: "mcp.query"}) // refused: no actor
	if len(got) != 2 || got[0].action != "gateway.read" || got[0].seq != 1 || got[0].failed || got[0].took <= 0 ||
		got[1].action != "mcp.query" || !got[1].failed {
		t.Fatalf("observed: %+v", got)
	}
}

// The service does not need to own the table. A role that may only SELECT and INSERT can
// run it, and that role cannot change records even by dropping the triggers first.
func testServiceRoleCanOnlyAppendAndRead(t *testing.T) {
	ownerDSN := newSchema(t)
	owner := openPostgres(t, ownerDSN) // creates the table and triggers
	if owner.Backend() != "postgres" {
		t.Fatalf("backend: %s", owner.Backend())
	}
	_ = owner.Write(ctx, Record{Actor: "user:a", Action: "x"})

	u, _ := url.Parse(ownerDSN)
	schema := u.Query().Get("search_path")
	role := "svc_" + strings.TrimPrefix(schema, "ostrog_test_")
	for _, stmt := range []string{
		`CREATE ROLE ` + role + ` LOGIN PASSWORD 'svc-pass-for-tests'`,
		`GRANT USAGE ON SCHEMA ` + schema + ` TO ` + role,
		`GRANT SELECT, INSERT ON ` + schema + `.audit TO ` + role,
	} {
		if _, err := owner.DB().Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = owner.DB().Exec(`DROP OWNED BY ` + role)
		_, _ = owner.DB().Exec(`DROP ROLE ` + role)
	})
	u.User = url.UserPassword(role, "svc-pass-for-tests")
	svc := openPostgres(t, u.String()) // must not try to change the schema
	rec, err := svc.Append(ctx, Record{Actor: "user:b", Action: "y"})
	if err != nil || rec.Seq != 2 {
		t.Fatalf("the service role must be able to append: %+v %v", rec, err)
	}
	if got, err := svc.Query(ctx, Filter{}); err != nil || len(got) != 2 {
		t.Fatalf("the service role must be able to read: %d %v", len(got), err)
	}
	for _, stmt := range []string{
		`UPDATE audit SET actor = 'user:z'`,
		`DELETE FROM audit`,
		`TRUNCATE audit`,
		`DROP TRIGGER audit_no_change ON audit`,
		`ALTER TABLE audit DISABLE TRIGGER ALL`,
		`DROP TABLE audit`,
	} {
		if _, err := svc.DB().Exec(stmt); err == nil {
			t.Errorf("the service role must not be able to run: %s", stmt)
		}
	}
	if res, _ := owner.Verify(ctx); res.FirstBroken != 0 || res.Head.Count != 2 {
		t.Fatalf("chain: %+v", res)
	}
}
