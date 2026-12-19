package changereq

import (
	"errors"
	"testing"

	"github.com/sanyaden/ostrog/internal/model"
)

// The review queue of the security role: lowerings of a data class wait there as stored
// requests, and a member of the security group decides them without a grant on the object.
func TestTheSecurityQueue(t *testing.T) {
	s, reg, records := ruled(t)
	lone := model.Principal{ID: "sam", Kind: model.KindUser, Groups: []string{"security"}}
	both := model.Principal{ID: "sue", Kind: model.KindUser, Groups: []string{"security", "editors"}}
	agent := model.Principal{ID: "bot", Kind: model.KindServicePrincipal, Groups: []string{"security"}}
	if _, err := reg.SetClass(guard, pages, "internal"); err != nil {
		t.Fatal(err)
	}

	out, err := s.SetClass(ctx, editor, pages, "public")
	if err != nil || out.Changed || len(out.Waiting) != 1 {
		t.Fatalf("%+v %v", out, err)
	}
	first := out.Waiting[0]
	if first.Approver != "security" || first.Assignee != "group:security" || first.SelfApproval || *first.Base != "internal" || *first.Value != "public" || first.Created.IsZero() {
		t.Fatalf("%+v", first)
	}
	if got, _ := reg.Get(pages); got.DataClass != "internal" {
		t.Fatalf("the old class stays until security decides: %+v", got)
	}
	for _, p := range []model.Principal{editor, owner, agent} {
		if _, err := s.Queue(ctx, p); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s reads the queue: %v", p.Ref(), err)
		}
	}
	if _, err := s.Approve(ctx, editor, first.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("the requester approves a lowering: %v", err)
	}
	if _, err := s.Approve(ctx, owner, first.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("the owner approves a lowering: %v", err)
	}

	// Scenario: Restart - the review is still in the queue.
	again, err := New(ctx, s.db, false, s.Authz, s.Record)
	if err != nil {
		t.Fatal(err)
	}
	again.Rules = s.Rules
	queue, err := again.Queue(ctx, lone)
	if err != nil || len(queue) != 1 || queue[0].ID != first.ID || *queue[0].Current != "internal" || !queue[0].MayDecide || queue[0].Requester != "user:eve" {
		t.Fatalf("%+v %v", queue, err)
	}

	// Scenario: Reject - the old class stays and the requester sees the reason.
	if _, err := s.Reject(ctx, lone, first.ID, "  "); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a rejection without a reason: %v", err)
	}
	if done, err := s.Reject(ctx, lone, first.ID, "these pages are internal"); err != nil || done.Status != Rejected {
		t.Fatalf("%+v %v", done, err)
	}
	if got, _ := reg.Get(pages); got.DataClass != "internal" {
		t.Fatalf("%+v", got)
	}
	list, err := s.List(ctx, editor, pages)
	if err != nil || list[0].ID != first.ID || list[0].DecisionReason != "these pages are internal" || list[0].DecidedBy != "user:sam" {
		t.Fatalf("%+v %v", list, err)
	}
	if queue, _ := s.Queue(ctx, lone); len(queue) != 0 {
		t.Fatalf("a decided review leaves the queue: %+v", queue)
	}

	// Scenario: Approve - the new class applies, as the approver, for the requester.
	out, _ = s.SetClass(ctx, editor, pages, "public")
	if done, err := s.Approve(ctx, lone, out.Waiting[0].ID); err != nil || done.Status != Approved || *done.Current != "public" {
		t.Fatalf("%+v %v", done, err)
	}
	if got, _ := reg.Get(pages); got.DataClass != "public" {
		t.Fatalf("%+v", got)
	}
	last := (*records)[len(*records)-1]
	if last != "request.approve|user:sam|allow" {
		t.Fatalf("%v", *records)
	}

	// A member of the security group who may change the object lowers alone and at once.
	if _, err := reg.SetClass(guard, pages, "internal"); err != nil {
		t.Fatal(err)
	}
	if out, err := s.SetClass(ctx, both, pages, "public"); err != nil || !out.Changed || len(out.Waiting) != 0 {
		t.Fatalf("%+v %v", out, err)
	}

	// A review is not applied to a class other than the one the requester saw.
	if _, err := reg.SetClass(guard, pages, "internal"); err != nil {
		t.Fatal(err)
	}
	out, _ = s.SetClass(ctx, editor, pages, "public")
	if _, err := reg.SetClass(guard, pages, "personal"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Approve(ctx, lone, out.Waiting[0].ID); !errors.Is(err, ErrStale) {
		t.Fatalf("%v", err)
	}
	if got, _ := reg.Get(pages); got.DataClass != "personal" {
		t.Fatalf("%+v", got)
	}

	// The queue fails closed when the table cannot be read.
	_ = s.db.Close()
	if _, err := s.Queue(ctx, lone); err == nil {
		t.Fatal("a queue from a closed database")
	}
}
