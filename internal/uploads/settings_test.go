// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package uploads

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/authz"
)

// Requirement: an operator sets how long a deleted file can be restored.
func TestTheRestorePeriodIsAStoredSetting(t *testing.T) {
	e, now := withFile(t)
	// Without a setting and without a configured value the default applies.
	g, err := e.GraceSetting(ctx)
	if err != nil || g.Source != SourceDefault || g.Seconds != 30*86400 || g.SettingDays != nil || g.DefaultDays != 30 || g.MinDays != 1 || g.MaxDays != 365 {
		t.Fatalf("%+v %v", g, err)
	}
	// Scenario: out of range - refused, nothing changes.
	for _, days := range []int{0, -3, 366} {
		if _, err := e.SetGrace(ctx, "user:op", days); !errors.Is(err, ErrGraceRange) {
			t.Fatalf("%d: %v", days, err)
		}
	}
	// Scenario: audit storage is down - the period stays as it was.
	e.down = true
	if _, err := e.SetGrace(ctx, "user:op", 14); !errors.Is(err, ErrAudit) {
		t.Fatalf("%v", err)
	}
	e.down = false
	if g, _ := e.GraceSetting(ctx); g.Source != SourceDefault {
		t.Fatalf("%+v", g)
	}
	// Scenario: an operator changes the period - on record first, then in force.
	g, err = e.SetGrace(ctx, "user:op", 14)
	if err != nil || g.Source != SourceSetting || *g.SettingDays != 14 || g.Seconds != 14*86400 || g.ChangedBy != "user:op" || !g.Changed.Equal(*now) {
		t.Fatalf("%+v %v", g, err)
	}
	if last := e.records[len(e.records)-1]; last != "uploads.grace_change|user:op||allow|from 30 days (default) to 14 days" {
		t.Fatal(last)
	}
	until, err := e.Delete(ctx, ann, prices)
	if err != nil || !until.Equal(now.Add(14*24*time.Hour)) {
		t.Fatalf("%v %v", until, err)
	}
	// Scenario: a file deleted before the change keeps its date.
	if g, err = e.SetGrace(ctx, "admin", 2); err != nil || *g.SettingDays != 2 {
		t.Fatalf("%+v %v", g, err)
	}
	list, err := e.ListDeleted(ctx, ann)
	if err != nil || len(list) != 1 || !list[0].PurgeAfter.Equal(now.Add(14*24*time.Hour)) {
		t.Fatalf("%+v %v", list, err)
	}
	// Scenario: the configuration file also sets a period - the setting wins and the answer says both.
	e.Grace = 36 * time.Hour
	if g, _ = e.GraceSetting(ctx); g.Source != SourceSetting || g.Seconds != 2*86400 || g.ConfiguredSeconds != 36*3600 {
		t.Fatalf("%+v", g)
	}
	// Scenario: another replica - a second process on the same database reads the new period.
	other, err := New(ctx, e.log.DB(), false, &authz.Authorizer{Grants: e.grants, Objects: e.reg, Policies: e.Authz.Policies}, e.Store, nil)
	if err != nil {
		t.Fatal(err)
	}
	if g, err := other.GraceSetting(ctx); err != nil || g.Source != SourceSetting || g.Seconds != 2*86400 {
		t.Fatalf("%+v %v", g, err)
	}
	// Scenario: the setting is removed - the file's value applies again, on record.
	e.down = true
	if _, err := e.ResetGrace(ctx, "user:op"); !errors.Is(err, ErrAudit) {
		t.Fatalf("%v", err)
	}
	e.down = false
	g, err = e.ResetGrace(ctx, "user:op")
	if err != nil || g.Source != SourceConfiguration || g.Seconds != 36*3600 || g.SettingDays != nil {
		t.Fatalf("%+v %v", g, err)
	}
	if last := e.records[len(e.records)-1]; last != "uploads.grace_reset|user:op||allow|from 2 days" {
		t.Fatal(last)
	}
	n := len(e.records)
	if g, err = e.ResetGrace(ctx, "user:op"); err != nil || len(e.records) != n {
		t.Fatalf("removing what is not there is not a change: %+v %v", g, err)
	}
	if g, err = e.SetGrace(ctx, "user:op", 5); err != nil || !strings.HasSuffix(e.records[len(e.records)-1], "from 36h0m0s (configuration) to 5 days") {
		t.Fatalf("%+v %v %s", g, err, e.records[len(e.records)-1])
	}
	// A stored value that cannot be read stops a deletion: the period is never a guess.
	if _, err := e.Restore(ctx, ann, prices); err != nil {
		t.Fatal(err)
	}
	for _, junk := range []string{`value = 'soon'`, `value = '999'`, `value = '5', changed = 'junk'`} {
		if _, err := e.log.DB().ExecContext(ctx, `UPDATE upload_settings SET `+junk); err != nil {
			t.Fatal(err)
		}
		if _, err := e.GraceSetting(ctx); err == nil {
			t.Fatalf("%s is read as a period", junk)
		}
		if _, err := e.Delete(ctx, ann, prices); err == nil {
			t.Fatalf("%s: a file was deleted under an unreadable period", junk)
		}
		if _, err := e.SetGrace(ctx, "user:op", 9); err == nil {
			t.Fatal("a change over an unreadable value has no old value to record")
		}
		if _, err := e.ResetGrace(ctx, "user:op"); err == nil {
			t.Fatal("a reset over an unreadable value")
		}
	}
	if !e.Stored(ctx, prices) {
		t.Fatal("the file stays")
	}
	// Without the table the setting is unavailable, and the configured value applies.
	if _, err := e.log.DB().ExecContext(ctx, `DROP TABLE upload_settings`); err != nil {
		t.Fatal(err)
	}
	e.settings = false
	if g, err := e.GraceSetting(ctx); err != nil || g.Source != SourceConfiguration {
		t.Fatalf("%+v %v", g, err)
	}
	if _, err := e.SetGrace(ctx, "user:op", 9); !errors.Is(err, ErrNoSettings) {
		t.Fatalf("%v", err)
	}
	if _, err := e.ResetGrace(ctx, "user:op"); !errors.Is(err, ErrNoSettings) {
		t.Fatalf("%v", err)
	}
	e.Record = nil
	if err := e.note(ctx, "x", "y", "z"); err != nil {
		t.Fatal(err)
	}
}
