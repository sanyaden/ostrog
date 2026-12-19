package audit

import (
	"context"
	"testing"
	"time"
)

func openTest(t *testing.T) *Log {
	t.Helper()
	l, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func TestAgentCallRecordsAgentAndUser(t *testing.T) {
	l := openTest(t)
	ctx := context.Background()
	if _, err := l.Append(ctx, Record{Actor: "agent-1", OnBehalfOf: "ann", Action: "mcp.search_assets", Decision: "allow"}); err != nil {
		t.Fatal(err)
	}
	recs, err := l.Query(ctx, Filter{OnBehalfOf: "ann"})
	if err != nil || len(recs) != 1 || recs[0].Actor != "agent-1" {
		t.Fatalf("got %v %v", recs, err)
	}
}

func TestRecordsCannotBeChangedThroughStorage(t *testing.T) {
	l := openTest(t)
	ctx := context.Background()
	l.Append(ctx, Record{Actor: "ann", Action: "read"})
	if _, err := l.DB().Exec(`UPDATE audit SET actor = 'mallory'`); err == nil {
		t.Fatal("update must be refused")
	}
	if _, err := l.DB().Exec(`DELETE FROM audit`); err == nil {
		t.Fatal("delete must be refused")
	}
}

func TestChainVerificationFindsFirstBrokenRecord(t *testing.T) {
	l := openTest(t)
	ctx := context.Background()
	for _, a := range []string{"a", "b", "c"} {
		if _, err := l.Append(ctx, Record{Actor: a, Action: "read"}); err != nil {
			t.Fatal(err)
		}
	}
	if seq, err := l.Verify(ctx); err != nil || seq != 0 {
		t.Fatalf("intact chain reported broken at %d (%v)", seq, err)
	}
	// Simulate tampering by someone with raw storage access who drops the trigger.
	if _, err := l.DB().Exec(`DROP TRIGGER audit_no_update; UPDATE audit SET actor = 'mallory' WHERE seq = 2`); err != nil {
		t.Fatal(err)
	}
	if seq, _ := l.Verify(ctx); seq != 2 {
		t.Fatalf("want break at 2, got %d", seq)
	}
}

func TestAllCallsOfOneAgentInADay(t *testing.T) {
	l := openTest(t)
	ctx := context.Background()
	day := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	cur := day.Add(-time.Hour)
	l.now = func() time.Time { cur = cur.Add(2 * time.Hour); return cur }
	for i := 0; i < 15; i++ {
		actor := "agent-1"
		if i%3 == 0 {
			actor = "agent-2"
		}
		l.Append(ctx, Record{Actor: actor, Action: "mcp.get_asset"})
	}
	recs, err := l.Query(ctx, Filter{Actor: "agent-1", From: day, To: day.Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) == 0 {
		t.Fatal("expected records")
	}
	for i, r := range recs {
		if r.Actor != "agent-1" || r.Time.Before(day) || !r.Time.Before(day.Add(24*time.Hour)) {
			t.Fatalf("unexpected record %+v", r)
		}
		if i > 0 && r.Seq <= recs[i-1].Seq {
			t.Fatal("not in time order")
		}
	}
}
