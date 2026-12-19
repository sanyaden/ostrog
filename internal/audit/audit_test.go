package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func open(t *testing.T) *Log {
	t.Helper()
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
	for _, s := range []string{`DROP TRIGGER audit_no_update`, `DROP TRIGGER audit_no_delete`, stmt} {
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
