package changereq

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/changerules"
	"github.com/sanyaden/ostrog/internal/model"
)

// shelf stands for the store of uploaded files.
type shelf struct {
	needs   bool
	needErr error
	gone    bool
	fail    error
	deleted []string
}

var until = time.Date(2026, 3, 8, 12, 0, 0, 0, time.UTC)

func (f *shelf) NeedsSecurity(context.Context, model.Principal, string) (bool, error) {
	return f.needs, f.needErr
}

func (f *shelf) Delete(_ context.Context, p model.Principal, object string) (time.Time, error) {
	f.deleted = append(f.deleted, object+" by "+p.Ref())
	return until, f.fail
}

func (f *shelf) DeleteApproved(_ context.Context, by model.Principal, requester, note, object string) (time.Time, error) {
	if f.fail != nil {
		return time.Time{}, f.fail
	}
	f.deleted = append(f.deleted, object+" by "+by.Ref()+" for "+requester+", "+note)
	return until, nil
}

func (f *shelf) Stored(context.Context, string) bool { return !f.gone }

// Requirement: deleting a file of the two highest classes waits for security.
func TestDeletingAFileOfAProtectedClassWaitsForSecurity(t *testing.T) {
	s, _, records := ruled(t)
	if _, err := s.DeleteFile(ctx, owner, pages); !errors.Is(err, ErrNotFound) || s.DeleteWaits(ctx, owner, pages) {
		t.Fatalf("without a store of files: %v", err)
	}
	files := &shelf{}
	s.Files = files

	// Scenario: a file of a lower class, or a security member who owns the file - at once.
	out, err := s.DeleteFile(ctx, owner, pages)
	if err != nil || !out.Deleted || !out.PurgeAfter.Equal(until) || out.Waiting != nil || s.DeleteWaits(ctx, owner, pages) {
		t.Fatalf("%+v %v", out, err)
	}
	files.fail = errors.New("no audit")
	if _, err := s.DeleteFile(ctx, owner, pages); err == nil {
		t.Fatal("a deletion that failed")
	}
	files.fail, files.needErr = nil, errors.New("not yours")
	if _, err := s.DeleteFile(ctx, reader, pages); err == nil || s.DeleteWaits(ctx, reader, pages) {
		t.Fatalf("%v", err)
	}
	files.needErr, files.needs, files.deleted = nil, true, nil

	// Scenario: the owner deletes a restricted file - the file stays and a request waits.
	out, err = s.DeleteFile(ctx, owner, pages)
	if err != nil || out.Deleted || out.Waiting == nil || len(files.deleted) != 0 || !s.DeleteWaits(ctx, owner, pages) {
		t.Fatalf("%+v %v", out, err)
	}
	w := *out.Waiting
	if w.Field != FieldDelete || w.Value != nil || w.Approver != "security" || w.Assignee != "group:security" || w.Rule != changerules.RuleFloorDelete || w.SelfApproval || !w.MayWithdraw || w.Requester != "user:olga" {
		t.Fatalf("%+v", w)
	}
	if last := (*records)[len(*records)-1]; last != "request.file|user:olga|allow" {
		t.Fatal(last)
	}
	// Scenario: asked twice - the waiting request is returned, whoever asks.
	for p, mine := range map[*model.Principal]bool{&owner: true, &editor: false} {
		again, err := s.DeleteFile(ctx, *p, pages)
		if err != nil || again.Waiting == nil || again.Waiting.ID != w.ID || again.Waiting.MayWithdraw != mine {
			t.Fatalf("%+v %v", again, err)
		}
	}
	queue, err := s.Queue(ctx, guard)
	if err != nil || len(queue) != 1 || queue[0].ID != w.ID || !queue[0].MayDecide {
		t.Fatalf("%+v %v", queue, err)
	}
	// Scenario: a holder of MANAGE or the owner does not decide it; nor does the requester.
	for _, p := range []model.Principal{owner, editor} {
		if _, err := s.Approve(ctx, p, w.ID); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s: %v", p.Ref(), err)
		}
	}
	// A deletion that fails leaves the request open.
	files.fail = errors.New("no audit")
	if back, err := s.Approve(ctx, guard, w.ID); err == nil || back.Status != Open {
		t.Fatalf("%+v %v", back, err)
	}
	files.fail = nil
	// Scenario: security approves.
	done, err := s.Approve(ctx, guard, w.ID)
	if err != nil || done.Status != Approved || len(files.deleted) != 1 || !strings.HasPrefix(files.deleted[0], pages+" by user:sec for user:olga, request ") {
		t.Fatalf("%+v %v %v", done, err, files.deleted)
	}
	// Scenario: security rejects - the file stays and the requester sees the reason.
	out, _ = s.DeleteFile(ctx, editor, pages)
	if done, err := s.Reject(ctx, guard, out.Waiting.ID, "it is still needed"); err != nil || done.Status != Rejected || len(files.deleted) != 1 {
		t.Fatalf("%+v %v", done, err)
	}
	// Scenario: the file is gone when security decides.
	out, _ = s.DeleteFile(ctx, owner, pages)
	files.gone = true
	if back, err := s.Approve(ctx, guard, out.Waiting.ID); !errors.Is(err, ErrStale) || back.Status != Open || len(files.deleted) != 1 {
		t.Fatalf("%+v %v", back, err)
	}
	if done, err := s.Withdraw(ctx, owner, out.Waiting.ID); err != nil || done.Status != Withdrawn {
		t.Fatalf("%+v %v", done, err)
	}
	_ = s.db.Close()
	if _, err := s.DeleteFile(ctx, owner, pages); err == nil {
		t.Fatal("a request from a closed database")
	}
}
