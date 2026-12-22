package uploads

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/tags"
)

var boss = model.Principal{ID: "bea", Kind: model.KindUser, Groups: []string{"staff", "managers"}}

func withFile(t *testing.T) (*env, *time.Time) {
	t.Helper()
	e := sqlite(t)
	// Accepted changes are stored, as in the running service, so they outlive a deletion.
	e.reg.PersistWith(func(tags.Event) error { return nil })
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	e.SetClock(func() time.Time { return now })
	if err := e.grants.Grant(model.Principal{ID: "root", Kind: model.KindUser}, "lake.docs", "group:managers", grants.Manage); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Upload(ctx, ann, Request{Schema: "lake.docs", FileName: "prices.csv", Class: "public", Description: "Prices"}, strings.NewReader("a,b\n")); err != nil {
		t.Fatal(err)
	}
	return e, &now
}

const prices = "lake.docs.prices"

func TestDeleteRestoreAndRemoval(t *testing.T) {
	e, now := withFile(t)
	// The class is raised after the upload: a restore must bring that class back.
	if _, err := e.reg.SetClass(ann, prices, "internal"); err != nil {
		t.Fatal(err)
	}
	// Scenario: Not the owner - refused and audited. A stranger does not learn the file exists.
	if _, err := e.Delete(ctx, rob, prices); !errors.Is(err, ErrNotYours) {
		t.Fatalf("%v", err)
	}
	if _, err := e.Delete(ctx, stranger, prices); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if e.MayDelete(ctx, rob, prices) || !e.MayDelete(ctx, ann, prices) || !e.MayDelete(ctx, boss, prices) || e.MayDelete(ctx, ann, "lake.docs.absent") {
		t.Fatal("the owner and a holder of MANAGE may delete")
	}
	agent := model.Principal{ID: "bot", Kind: model.KindServicePrincipal, Groups: []string{"staff", "managers"}, OnBehalfOf: &boss}
	if e.MayDelete(ctx, agent, prices) {
		t.Fatal("an agent does not delete")
	}
	if last := e.records[len(e.records)-1]; !strings.HasPrefix(last, "upload.delete_refused|user:rob|"+prices+"|deny") {
		t.Fatal(last)
	}
	// Scenario: Audit storage is down - nothing is deleted.
	e.down = true
	if _, err := e.Delete(ctx, ann, prices); !errors.Is(err, ErrAudit) {
		t.Fatalf("%v", err)
	}
	if _, err := e.Delete(ctx, rob, prices); !errors.Is(err, ErrAudit) {
		t.Fatalf("%v", err)
	}
	e.down = false
	if _, ok := e.reg.Get(prices); !ok {
		t.Fatal("still there")
	}
	// Scenario: Owner deletes - reads are refused at once, it leaves the catalog, audited with the owner.
	until, err := e.Delete(ctx, ann, prices)
	if err != nil || !until.Equal(now.Add(DefaultGrace)) || DefaultGrace != 30*24*time.Hour {
		t.Fatalf("a deleted file can be restored for 30 days by default: %v %v", until, err)
	}
	if _, ok := e.reg.Get(prices); ok {
		t.Fatal("a deleted file is not an object")
	}
	if _, _, err := e.Open(ctx, ann, prices); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if _, err := e.Delete(ctx, ann, prices); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleting twice: %v", err)
	}
	if last := e.records[len(e.records)-1]; !strings.HasPrefix(last, "upload.delete|user:ann|"+prices+"|allow|can be restored until 2026-03-31T12:00:00Z") {
		t.Fatal(last)
	}
	if e.files(t) != 1 {
		t.Fatal("the bytes are kept during the grace period")
	}
	// The name is not free while the deleted file holds it.
	if _, err := e.Upload(ctx, ann, Request{Schema: "lake.docs", FileName: "prices.csv"}, strings.NewReader("x")); !errors.Is(err, ErrExists) {
		t.Fatalf("%v", err)
	}
	// Who sees it among the deleted: the owner and a holder of MANAGE.
	for who, want := range map[*model.Principal]int{&ann: 1, &boss: 1, &rob: 0, &stranger: 0} {
		list, err := e.ListDeleted(ctx, *who)
		if err != nil || len(list) != want {
			t.Fatalf("%s: %+v %v", who.ID, list, err)
		}
		if want == 1 && (list[0].DeletedBy != "user:ann" || !list[0].PurgeAfter.Equal(until) || list[0].FileName != "prices.csv") {
			t.Fatalf("%+v", list[0])
		}
	}
	// Removal does nothing before the grace period ends.
	if n, err := e.Purge(ctx); err != nil || n != 0 {
		t.Fatalf("%d %v", n, err)
	}
	// Scenario: Restore within the grace period - readable again under the same class and policies.
	if _, err := e.Restore(ctx, rob, prices); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	e.down = true
	if _, err := e.Restore(ctx, ann, prices); !errors.Is(err, ErrAudit) {
		t.Fatalf("%v", err)
	}
	e.down = false
	*now = now.Add(29 * 24 * time.Hour)
	f, err := e.Restore(ctx, boss, prices)
	if err != nil || f.Object != prices {
		t.Fatalf("%+v %v", f, err)
	}
	res, ok := e.reg.Get(prices)
	if !ok || res.DataClass != "internal" || res.Comment != "Prices" || e.grants.Owner(prices) != "user:ann" {
		t.Fatalf("%+v", res)
	}
	if _, body, err := e.Open(ctx, ann, prices); err != nil {
		t.Fatal(err)
	} else {
		_ = body.Close()
	}
	if _, err := e.Restore(ctx, ann, prices); !errors.Is(err, ErrNotFound) {
		t.Fatalf("restoring what is not deleted: %v", err)
	}
	if list, _ := e.ListDeleted(ctx, ann); len(list) != 0 {
		t.Fatalf("%+v", list)
	}

	// Scenario: Grace period ends - the file is removed from storage, the object stays unregistered, audited.
	e.Grace = time.Hour
	if _, err := e.Delete(ctx, boss, prices); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Hour)
	if list, _ := e.ListDeleted(ctx, ann); len(list) != 0 {
		t.Fatal("past the grace period it is no longer offered")
	}
	if _, err := e.Restore(ctx, ann, prices); !errors.Is(err, ErrGone) {
		t.Fatalf("%v", err)
	}
	e.down = true
	if n, err := e.Purge(ctx); !errors.Is(err, ErrAudit) || n != 0 || e.files(t) != 1 {
		t.Fatalf("no record, no removal: %d %v", n, err)
	}
	e.down = false
	if n, err := e.Purge(ctx); err != nil || n != 1 || e.files(t) != 0 {
		t.Fatalf("%d %v", n, err)
	}
	if last := e.records[len(e.records)-1]; !strings.HasPrefix(last, "upload.purge|ostrog|"+prices+"|allow|prices.csv, 4 bytes, sha256 ") || !strings.HasSuffix(last, "deleted by user:bea") {
		t.Fatal(last)
	}
	if n, err := e.Purge(ctx); err != nil || n != 0 {
		t.Fatalf("removing twice: %d %v", n, err)
	}
	if _, err := e.Restore(ctx, ann, prices); !errors.Is(err, ErrGone) {
		t.Fatalf("%v", err)
	}
	// The name of a removed file is not given to another object, and its owner is forgotten.
	if _, err := e.Upload(ctx, ann, Request{Schema: "lake.docs", FileName: "prices.csv"}, strings.NewReader("x")); !errors.Is(err, ErrExists) {
		t.Fatalf("%v", err)
	}
	if e.grants.Owner(prices) != "" {
		t.Fatal(e.grants.Owner(prices))
	}
}

func TestAnotherProcessSeesDeletionsAndRestores(t *testing.T) {
	e, _ := withFile(t)
	other := setup(t, e.log, false)
	other.Store = e.Store
	if err := other.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Delete(ctx, ann, prices); err != nil {
		t.Fatal(err)
	}
	if _, ok := other.reg.Get(prices); !ok {
		t.Fatal("not refreshed yet")
	}
	if err := other.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := other.reg.Get(prices); ok {
		t.Fatal("deleted elsewhere, closed here")
	}
	if _, err := e.Restore(ctx, ann, prices); err != nil {
		t.Fatal(err)
	}
	if err := other.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := other.reg.Get(prices); !ok {
		t.Fatal("restored elsewhere, back here")
	}
	// Stored values that cannot be read are an error, not an empty list.
	if _, err := e.Delete(ctx, ann, prices); err != nil {
		t.Fatal(err)
	}
	if _, err := e.log.DB().ExecContext(ctx, `UPDATE uploads SET purge_after = 'junk'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ListDeleted(ctx, ann); err == nil {
		t.Fatal("unreadable time")
	}
	if _, err := e.Purge(ctx); err == nil {
		t.Fatal("unreadable time")
	}
	if _, err := e.Restore(ctx, ann, prices); err == nil {
		t.Fatal("unreadable time")
	}
}

// Requirement: deleting a file of the two highest classes waits for security.
func TestAFileOfAProtectedClassIsNotDeletedAlone(t *testing.T) {
	e, now := withFile(t)
	for class, want := range map[string]bool{"public": false, "internal": false, "confidential": false, "personal": true, "restricted": true, "unknown": false} {
		if e.Protected(class) != want {
			t.Errorf("%s: protected %v", class, !want)
		}
	}
	gus := model.Principal{ID: "gus", Kind: model.KindUser, Groups: []string{"security"}}
	sid := model.Principal{ID: "sid", Kind: model.KindUser, Groups: []string{"staff", "managers", "security"}}
	// Scenario: a file of a lower class - nobody waits.
	if needs, err := e.NeedsSecurity(ctx, ann, prices); err != nil || needs {
		t.Fatalf("%v %v", needs, err)
	}
	// The class that counts is the one the file has now, not the one it was uploaded with.
	if _, err := e.reg.SetClass(ann, prices, "personal"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []model.Principal{ann, boss} {
		if needs, err := e.NeedsSecurity(ctx, p, prices); err != nil || !needs {
			t.Fatalf("%s: %v %v", p.Ref(), needs, err)
		}
	}
	if needs, err := e.NeedsSecurity(ctx, sid, prices); err != nil || needs {
		t.Fatalf("a security member who may delete does not wait: %v %v", needs, err)
	}
	if _, err := e.NeedsSecurity(ctx, rob, prices); !errors.Is(err, ErrNotYours) {
		t.Fatalf("%v", err)
	}
	if _, err := e.NeedsSecurity(ctx, stranger, prices); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	// Scenario: the owner deletes a restricted file - the file stays, on record.
	for _, p := range []model.Principal{ann, boss} {
		if _, err := e.Delete(ctx, p, prices); !errors.Is(err, ErrNeedsSecurity) {
			t.Fatalf("%s: %v", p.Ref(), err)
		}
	}
	if last := e.records[len(e.records)-1]; !strings.HasPrefix(last, "upload.delete_refused|user:bea|"+prices+"|deny|a file of this class") {
		t.Fatal(last)
	}
	if !e.Stored(ctx, prices) || e.Stored(ctx, "lake.docs.absent") {
		t.Fatal("the file stays until security decides")
	}
	e.down = true
	if _, err := e.Delete(ctx, ann, prices); !errors.Is(err, ErrAudit) {
		t.Fatalf("%v", err)
	}
	if _, err := e.NeedsSecurity(ctx, rob, prices); !errors.Is(err, ErrAudit) {
		t.Fatalf("%v", err)
	}
	e.down = false
	// Scenario: security approves - only a person of the security group does.
	agent := model.Principal{ID: "bot", Kind: model.KindServicePrincipal, Groups: []string{"security"}, OnBehalfOf: &gus}
	for _, p := range []model.Principal{boss, agent} {
		if _, err := e.DeleteApproved(ctx, p, "user:ann", "request 7", prices); !errors.Is(err, ErrNotYours) {
			t.Fatalf("%s: %v", p.Ref(), err)
		}
	}
	until, err := e.DeleteApproved(ctx, gus, "user:ann", "request 7", prices)
	if err != nil || !until.Equal(now.Add(DefaultGrace)) || e.Stored(ctx, prices) {
		t.Fatalf("%v %v", until, err)
	}
	if last := e.records[len(e.records)-1]; !strings.HasPrefix(last, "upload.delete|user:gus|"+prices+"|allow|approved by security for user:ann, request 7; can be restored until") {
		t.Fatal(last)
	}
	// The owner restores it within the period; it is recorded as deleted for the requester.
	list, err := e.ListDeleted(ctx, ann)
	if err != nil || len(list) != 1 || list[0].DeletedBy != "user:ann" {
		t.Fatalf("%+v %v", list, err)
	}
	if _, err := e.DeleteApproved(ctx, gus, "user:ann", "request 8", prices); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a file that is gone: %v", err)
	}
	if _, err := e.Restore(ctx, ann, prices); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.reg.Get(prices); got.DataClass != "personal" {
		t.Fatalf("%+v", got)
	}
	// Scenario: a security member who may delete the file - at once.
	if _, err := e.Delete(ctx, sid, prices); err != nil {
		t.Fatal(err)
	}
	// Membership of the security group alone gives no right to delete.
	if _, err := e.Restore(ctx, ann, prices); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Delete(ctx, gus, prices); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	// With a ladder of two classes only the highest is protected; with one, none.
	two, _ := tags.NewRegistry(tags.Config{Classes: model.Ladder{"open", "closed"}}, nil)
	e.Authz.Objects = two
	if e.Protected("open") || !e.Protected("closed") {
		t.Fatal("two classes")
	}
	one, _ := tags.NewRegistry(tags.Config{Classes: model.Ladder{"only"}}, nil)
	e.Authz.Objects = one
	if e.Protected("only") {
		t.Fatal("one class")
	}
}
