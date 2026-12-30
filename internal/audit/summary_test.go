// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/testenv"
)

func summarise(t *testing.T, l *Log) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	for i, r := range []Record{
		{Actor: "user:a", Action: "upload.create", Object: "m.s.x_1", Decision: "allow"},
		{Actor: "user:b", Action: "upload.read", Object: "m.s.x_1", Decision: "deny"},
		{Actor: "user:b", Action: "web.sign_in"},
	} {
		at := now.Add(time.Duration(i-3) * 24 * time.Hour)
		l.SetClock(func() time.Time { return at })
		if err := l.Write(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	l.SetClock(func() time.Time { return now })
	s, err := l.Summarize(ctx, Filter{})
	if err != nil || s.Total != 3 || s.Bucket != "day" || len(s.Times) != 3 || s.Times[0].Value != "2026-12-27" || len(s.Denied) != 1 || s.Denied[0].Value != "2026-12-28" {
		t.Fatalf("%+v %v", s, err)
	}
	if s.Actors[0] != (Tally{"user:b", 2}) || len(s.Objects) != 1 || s.Objects[0].Count != 2 {
		t.Fatalf("%+v", s)
	}
	s, err = l.Summarize(ctx, Filter{From: now.Add(-48 * time.Hour), Text: "SIGN_"})
	if err != nil || s.Total != 1 || s.Bucket != "hour" || s.Times[0].Value != "2026-12-29T12" {
		t.Fatalf("%+v %v", s, err)
	}
	recs, err := l.Query(ctx, Filter{Newest: true, Action: "upload.*", Limit: 1})
	if err != nil || len(recs) != 1 || recs[0].Action != "upload.read" {
		t.Fatalf("%+v %v", recs, err)
	}
	if recs, err = l.Query(ctx, Filter{Newest: true, Action: "upload.*", Before: recs[0].Seq}); err != nil || len(recs) != 1 || recs[0].Action != "upload.create" {
		t.Fatalf("%+v %v", recs, err)
	}
	if recs, err = l.Query(ctx, Filter{Action: "web.*,upload.read"}); err != nil || len(recs) != 2 {
		t.Fatalf("several actions: %+v %v", recs, err)
	}
	if recs, err = l.Query(ctx, Filter{Text: "s.x%1"}); err != nil || len(recs) != 0 {
		t.Fatalf("a percent sign is a percent sign: %+v %v", recs, err)
	}
}

func TestSummaryInSQLite(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	summarise(t, l)
	_ = l.Close()
	if _, err := l.Summarize(context.Background(), Filter{}); err == nil {
		t.Fatal("a closed log must be an error")
	}
}

func TestSummaryInPostgres(t *testing.T) {
	l, err := OpenPostgres(context.Background(), testenv.PostgresSchema(t))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	summarise(t, l)
}
