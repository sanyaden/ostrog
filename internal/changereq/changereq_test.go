package changereq

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/policy"
	"github.com/sanyaden/ostrog/internal/tags"
	"github.com/sanyaden/ostrog/internal/testenv"
)

var ctx = context.Background()

var (
	owner  = model.Principal{ID: "olga", Kind: model.KindUser}
	reader = model.Principal{ID: "rob", Kind: model.KindUser, Groups: []string{"staff"}}
	editor = model.Principal{ID: "eve", Kind: model.KindUser, Groups: []string{"editors"}}
)

func service(t *testing.T, log *audit.Log, postgres bool) (*Service, *tags.Registry, *[]string) {
	t.Helper()
	reg, err := tags.NewRegistry(tags.Config{Tags: []tags.TagDef{{Key: "domain", Values: []string{"sales", "web"}}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Register(model.Resource{Name: "main.web.pages", DataClass: "public", Comment: "Pages"}); err != nil {
		t.Fatal(err)
	}
	g := grants.NewStore(nil, nil)
	if err := g.Load(grants.Seed{Owners: map[string]string{"main": "user:olga"}, Grants: []grants.SeedGrant{
		{Securable: "main.web", Grantee: "group:staff", Privileges: []grants.Privilege{grants.Browse}},
		{Securable: "main.web", Grantee: "group:editors", Privileges: []grants.Privilege{grants.Browse, grants.Modify}},
	}}); err != nil {
		t.Fatal(err)
	}
	var records []string
	a := &authz.Authorizer{Grants: g, Objects: reg, Policies: policy.NewStore(model.DefaultLadder)}
	s, err := New(ctx, log.DB(), postgres, a, func(action, actor, object, decision, detail string) {
		records = append(records, action+"|"+actor+"|"+decision)
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, reg, &records
}

func str(v string) *string { return &v }

func exercise(t *testing.T, s *Service, reg *tags.Registry, records *[]string) {
	t.Helper()
	r, err := s.File(ctx, reader, "main.web.pages", "description", str("Public pages"), "  Clearer  ")
	if err != nil || r.ID == 0 || r.Reason != "Clearer" || r.Assignee != "user:olga" || *r.Base != "Pages" {
		t.Fatalf("%+v %v", r, err)
	}
	// A holder of MODIFY who is not the owner may decide too.
	done, err := s.Approve(ctx, editor, r.ID)
	if err != nil || done.Status != Approved || *done.Current != "Public pages" {
		t.Fatalf("%+v %v", done, err)
	}
	if got, _ := reg.Get("main.web.pages"); got.Comment != "Public pages" {
		t.Fatalf("%+v", got)
	}
	// An editor's own request is decided by someone else.
	own, err := s.File(ctx, editor, "main.web.pages", "description", str("Web pages"), "Say what they are")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Approve(ctx, editor, own.ID); !errors.Is(err, ErrOwn) {
		t.Fatalf("%v", err)
	}
	if _, err := s.Reject(ctx, owner, own.ID, strings.Repeat("x", MaxReason+1)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%v", err)
	}
	if done, err := s.Approve(ctx, owner, own.ID); err != nil || done.Status != Approved {
		t.Fatalf("%+v %v", done, err)
	}
	// An agent neither files nor decides.
	agent := model.Principal{ID: "bot", Kind: model.KindServicePrincipal, Groups: []string{"staff", "editors"}, OnBehalfOf: &owner}
	if _, err := s.File(ctx, agent, "main.web.pages", "description", str("x"), "y"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	third, _ := s.File(ctx, reader, "main.web.pages", "description", nil, "Remove it")
	if _, err := s.Approve(ctx, agent, third.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("%v", err)
	}
	if _, err := s.File(ctx, reader, "main.web.pages", "description", str(strings.Repeat("x", tags.MaxDescription+1)), "y"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%v", err)
	}
	// A change that cannot be stored leaves the request open.
	reg.PersistWith(func(tags.Event) error { return errors.New("disk full") })
	back, err := s.Approve(ctx, owner, third.ID)
	if !errors.Is(err, tags.ErrNotStored) || back.Status != Open {
		t.Fatalf("%+v %v", back, err)
	}
	reg.PersistWith(nil)
	if done, err := s.Approve(ctx, owner, third.ID); err != nil || done.Status != Approved || done.Current != nil {
		t.Fatalf("%+v %v", done, err)
	}
	list, err := s.List(ctx, reader, "main.web.pages")
	if err != nil || len(list) != 3 || list[0].ID != third.ID || list[2].ID != r.ID || list[2].Decided == nil {
		t.Fatalf("newest first: %+v %v", list, err)
	}
	if len(*records) == 0 || !strings.HasPrefix((*records)[0], "request.file|user:rob|allow") {
		t.Fatalf("%v", *records)
	}
	// A tag is decided by security: the owner's approval passes the request on.
	tag, err := s.File(ctx, reader, "main.web.pages", "tag:domain", str("web"), "Tag it")
	if err != nil {
		t.Fatal(err)
	}
	if passed, err := s.Approve(ctx, owner, tag.ID); !errors.Is(err, ErrPassedOn) || passed.Approver != "security" {
		t.Fatalf("%+v %v", passed, err)
	}
	if got, _ := reg.Get("main.web.pages"); len(got.Tags) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestRequestsInSQLite(t *testing.T) {
	log, err := audit.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	s, reg, records := service(t, log, false)
	exercise(t, s, reg, records)
	// Stored values that cannot be read are an error, not an empty list.
	if _, err := log.DB().ExecContext(ctx, `UPDATE change_requests SET decided = 'junk' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(ctx, reader, "main.web.pages"); err == nil {
		t.Fatal("unreadable decision time")
	}
	if _, err := log.DB().ExecContext(ctx, `UPDATE change_requests SET created = 'junk'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Approve(ctx, owner, 1); err == nil {
		t.Fatal("unreadable time")
	}
	s.Record = nil
	s.record("x", owner, "o", "allow", "") // no recorder, no panic
	if got := (&Service{postgres: true}).q("a = ? AND b = ?"); got != "a = $1 AND b = $2" {
		t.Fatal(got)
	}
}

func TestRejectWithdrawAndRefusals(t *testing.T) {
	log, err := audit.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	s, reg, _ := service(t, log, false)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	const obj = "main.web.pages"

	for name, f := range map[string]func() (Request, error){
		"no reason":     func() (Request, error) { return s.File(ctx, reader, obj, "description", str("x"), " ") },
		"other field":   func() (Request, error) { return s.File(ctx, reader, obj, "data_class", str("x"), "y") },
		"unknown tag":   func() (Request, error) { return s.File(ctx, reader, obj, "tag:nope", str("x"), "y") },
		"unknown value": func() (Request, error) { return s.File(ctx, reader, obj, "tag:domain", str("x"), "y") },
		"same value":    func() (Request, error) { return s.File(ctx, reader, obj, "description", str("Pages"), "y") },
		"nothing to remove": func() (Request, error) {
			return s.File(ctx, reader, obj, "tag:domain", str(""), "y")
		},
	} {
		if _, err := f(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	stranger := model.Principal{ID: "sam", Kind: model.KindUser}
	if _, err := s.File(ctx, stranger, obj, "description", str("x"), "y"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if _, err := s.List(ctx, stranger, obj); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}

	r, err := s.File(ctx, reader, obj, "description", str("New"), "Better")
	if err != nil || !r.Created.Equal(now) {
		t.Fatalf("%+v %v", r, err)
	}
	for name, f := range map[string]func() (Request, error){
		"stranger approves":   func() (Request, error) { return s.Approve(ctx, stranger, r.ID) },
		"missing request":     func() (Request, error) { return s.Approve(ctx, owner, 999) },
		"stranger withdraws":  func() (Request, error) { return s.Withdraw(ctx, stranger, r.ID) },
		"missing to reject":   func() (Request, error) { return s.Reject(ctx, owner, 999, "no") },
		"missing to withdraw": func() (Request, error) { return s.Withdraw(ctx, reader, 999) },
	} {
		if _, err := f(); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := s.Approve(ctx, reader, r.ID); !errors.Is(err, ErrOwn) && !errors.Is(err, ErrForbidden) {
		t.Fatalf("%v", err)
	}
	if _, err := s.Reject(ctx, reader, r.ID, "no"); !errors.Is(err, ErrOwn) && !errors.Is(err, ErrForbidden) {
		t.Fatalf("%v", err)
	}
	if _, err := s.Reject(ctx, owner, r.ID, "  "); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%v", err)
	}
	if _, err := s.Withdraw(ctx, owner, r.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("only the requester withdraws: %v", err)
	}
	done, err := s.Reject(ctx, owner, r.ID, "Not accurate")
	if err != nil || done.Status != Rejected || done.DecisionReason != "Not accurate" || done.DecidedBy != "user:olga" {
		t.Fatalf("%+v %v", done, err)
	}
	for name, f := range map[string]func() (Request, error){
		"approve":  func() (Request, error) { return s.Approve(ctx, owner, r.ID) },
		"reject":   func() (Request, error) { return s.Reject(ctx, owner, r.ID, "again") },
		"withdraw": func() (Request, error) { return s.Withdraw(ctx, reader, r.ID) },
	} {
		if _, err := f(); !errors.Is(err, ErrClosed) {
			t.Fatalf("%s a closed request: %v", name, err)
		}
	}

	w, _ := s.File(ctx, reader, obj, "description", str("Mine"), "Try")
	if done, err := s.Withdraw(ctx, reader, w.ID); err != nil || done.Status != Withdrawn {
		t.Fatalf("%+v %v", done, err)
	}

	// The object changed after the request was filed: the decider sees both and nothing is applied.
	st, _ := s.File(ctx, reader, obj, "description", str("Late"), "Try")
	if _, err := reg.Edit(owner, obj, str("Moved on"), nil); err != nil {
		t.Fatal(err)
	}
	back, err := s.Approve(ctx, owner, st.ID)
	if !errors.Is(err, ErrStale) || back.Status != Open || *back.Current != "Moved on" || *back.Base != "Pages" {
		t.Fatalf("%+v %v", back, err)
	}
	if got, _ := reg.Get(obj); got.Comment != "Moved on" {
		t.Fatalf("%+v", got)
	}
}

func TestRequestsInPostgres(t *testing.T) {
	log, err := audit.OpenPostgres(ctx, testenv.PostgresSchema(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	s, reg, records := service(t, log, true)
	exercise(t, s, reg, records)
	if _, _, _ = service(t, log, true); false { // a second process finds the table
		t.Fatal()
	}
}

func TestNewOnAClosedDatabase(t *testing.T) {
	log, _ := audit.Open(":memory:")
	_ = log.Close()
	if _, err := New(ctx, log.DB(), false, nil, nil); err == nil {
		t.Fatal("closed database")
	}
}
