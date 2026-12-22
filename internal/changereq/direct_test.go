package changereq

import (
	"errors"
	"strings"
	"testing"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/changerules"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/tags"
)

const rules = `version: 1
rules:
  - name: frozen
    actions: [description]
    tags: {domain: web}
    outcome: refuse
  - name: no-lowering-here
    actions: [class_lower]
    classes: [confidential]
    outcome: refuse
  - name: no-raising-to-the-top
    actions: [class_raise]
    classes: [personal]
    outcome: refuse
  - name: sensitive
    actions: [description, tag]
    classes: [personal, confidential]
    outcome: wait
    approver: security
  - name: stewards-approve-their-own
    actions: [description]
    actor: {groups_any: [stewards]}
    outcome: wait
    approver: owner
    self_approval: true
  - name: others-wait
    actions: [description]
    actor: {owner: false}
    outcome: wait
    approver: owner
  - name: small-edits
    actions: [description]
    actor: {kinds: [person]}
    outcome: apply
tests:
  - change: {action: description, class: public, tags: {domain: web}, actor: {kind: person}}
    expect: {outcome: refuse, rule: frozen}
  - change: {action: class_lower, class: confidential, actor: {kind: person}}
    expect: {outcome: refuse, rule: no-lowering-here}
  - change: {action: class_raise, class: personal, actor: {kind: person}}
    expect: {outcome: refuse, rule: no-raising-to-the-top}
  - change: {action: tag, class: personal, actor: {kind: person, owner: true}}
    expect: {outcome: wait, approver: security, rule: sensitive}
  - change: {action: description, class: public, actor: {kind: person, groups: [stewards]}}
    expect: {outcome: wait, approver: owner, self_approval: true, rule: stewards-approve-their-own}
  - change: {action: description, class: public, actor: {kind: person}}
    expect: {outcome: wait, approver: owner, rule: others-wait}
  - change: {action: description, class: public, actor: {kind: person, owner: true}}
    expect: {outcome: apply, rule: small-edits}
`

var (
	// guard is in the security group and may only browse; chief may also change objects.
	guard   = model.Principal{ID: "sec", Kind: model.KindUser, Groups: []string{"security", "staff"}}
	chief   = model.Principal{ID: "kim", Kind: model.KindUser, Groups: []string{"security", "editors"}}
	steward = model.Principal{ID: "stu", Kind: model.KindUser, Groups: []string{"stewards", "editors"}}
)

func ruled(t *testing.T) (*Service, *tags.Registry, *[]string) {
	t.Helper()
	log, err := audit.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	s, reg, records := service(t, log, false)
	s.Rules = changerules.NewStore(reg.Classes())
	if _, err := s.Rules.ApplyIf([]byte(rules), nil); err != nil {
		t.Fatal(err)
	}
	return s, reg, records
}

const pages = "main.web.pages"

// Requirement: class changes and governed tags are decided by security.
func TestWithoutRulesOnlyADescriptionChangesAtOnce(t *testing.T) {
	log, _ := audit.Open(":memory:")
	t.Cleanup(func() { _ = log.Close() })
	s, reg, _ := service(t, log, false)
	// Scenario: a holder of MODIFY changes a tag - the description in the same save
	// applies, the tag waits for security.
	out, err := s.Edit(ctx, editor, pages, str("New"), map[string]string{"domain": "web"})
	if err != nil || !out.Changed || len(out.Waiting) != 1 {
		t.Fatalf("%+v %v", out, err)
	}
	if w := out.Waiting[0]; w.Field != "tag:domain" || w.Approver != "security" || w.Assignee != "group:security" || w.Rule != changerules.RuleFloorTag || w.SelfApproval {
		t.Fatalf("%+v", w)
	}
	if out, err := s.Edit(ctx, editor, pages, str("New"), nil); err != nil || out.Changed {
		t.Fatalf("a save that changes nothing: %+v %v", out, err)
	}
	// Scenario: the owner raises a class - it waits, and the owner cannot approve it.
	out, err = s.SetClass(ctx, owner, pages, "internal")
	if err != nil || out.Changed || len(out.Waiting) != 1 || out.Waiting[0].Approver != "security" || out.Waiting[0].Rule != changerules.RuleFloorRaise || out.Waiting[0].SelfApproval {
		t.Fatalf("%+v %v", out, err)
	}
	if _, err := s.Approve(ctx, owner, out.Waiting[0].ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("%v", err)
	}
	if got, _ := reg.Get(pages); got.DataClass != "public" || len(got.Tags) != 0 {
		t.Fatalf("%+v", got)
	}
	// Scenario: a security member changes a class or a tag - alone and at once.
	if out, err := s.SetClass(ctx, chief, pages, "internal"); err != nil || !out.Changed || len(out.Waiting) != 0 {
		t.Fatalf("%+v %v", out, err)
	}
	if out, err := s.SetClass(ctx, chief, pages, "internal"); err != nil || out.Changed {
		t.Fatalf("the same class: %+v %v", out, err)
	}
	if out, err := s.Edit(ctx, chief, pages, nil, map[string]string{"domain": "sales"}); err != nil || !out.Changed || len(out.Waiting) != 0 {
		t.Fatalf("%+v %v", out, err)
	}
	if out, err := s.SetClass(ctx, chief, pages, "public"); err != nil || !out.Changed {
		t.Fatalf("a security member lowers alone: %+v %v", out, err)
	}
	if out, err := s.SetClass(ctx, chief, pages, "internal"); err != nil || !out.Changed {
		t.Fatalf("%+v %v", out, err)
	}
	// Membership of the security group alone gives no right to change the object.
	if _, err := s.SetClass(ctx, guard, pages, "personal"); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("%v", err)
	}
	// Lowering waits for security as a stored request.
	out, err = s.SetClass(ctx, editor, pages, "public")
	if err != nil || out.Changed || len(out.Waiting) != 1 || out.Waiting[0].Approver != "security" || out.Waiting[0].SelfApproval {
		t.Fatalf("%+v %v", out, err)
	}
	if got, _ := reg.Get(pages); got.DataClass != "internal" || got.Comment != "New" || got.Tags["domain"] != "sales" {
		t.Fatalf("%+v", got)
	}
	// No privilege: refused before any rule is consulted.
	if _, err := s.Edit(ctx, reader, pages, str("x"), nil); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("%v", err)
	}
	if _, err := s.SetClass(ctx, reader, pages, "personal"); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("%v", err)
	}
	for name, f := range map[string]func() (Saved, error){
		"unknown tag": func() (Saved, error) { return s.Edit(ctx, editor, pages, nil, map[string]string{"nope": "x"}) },
		"long description": func() (Saved, error) {
			return s.Edit(ctx, editor, pages, str(strings.Repeat("x", tags.MaxDescription+1)), nil)
		},
	} {
		if _, err := f(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := s.SetClass(ctx, editor, pages, "secret"); err == nil {
		t.Fatal("unknown class")
	}
}

func TestRulesDecideWhatAppliesAndWhatWaits(t *testing.T) {
	s, reg, records := ruled(t)

	// Scenario: Small change by a permitted person - applies, audited with the rule.
	// The tag in the same save waits for security: one save, two outcomes.
	out, err := s.Edit(ctx, owner, pages, str("Public pages"), map[string]string{"domain": "sales"})
	if err != nil || !out.Changed || len(out.Waiting) != 1 {
		t.Fatalf("%+v %v", out, err)
	}
	w := out.Waiting[0]
	if w.Field != "tag:domain" || *w.Value != "sales" || w.Base != nil || w.Approver != "security" || w.Rule != changerules.RuleFloorTag || w.Assignee != "group:security" || !w.MayWithdraw {
		t.Fatalf("%+v", w)
	}
	got, _ := reg.Get(pages)
	if got.Comment != "Public pages" || len(got.Tags) != 0 {
		t.Fatalf("%+v", got)
	}
	if !strings.Contains(strings.Join(*records, "\n"), "request.file|user:olga|allow") {
		t.Fatalf("%v", *records)
	}
	if _, err := s.Approve(ctx, owner, w.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("the owner decides a tag: %v", err)
	}
	if done, err := s.Approve(ctx, guard, w.ID); err != nil || done.Status != Approved {
		t.Fatalf("%+v %v", done, err)
	}
	// Scenario: Self-approval - someone else in the role has to approve.
	out, err = s.Edit(ctx, editor, pages, str("By Eve"), nil)
	if err != nil || out.Changed || len(out.Waiting) != 1 || out.Waiting[0].Rule != "others-wait" || out.Waiting[0].Assignee != "user:olga" {
		t.Fatalf("%+v %v", out, err)
	}
	w = out.Waiting[0]
	if _, err := s.Approve(ctx, editor, w.ID); !errors.Is(err, ErrOwn) {
		t.Fatalf("%v", err)
	}
	list, _ := s.List(ctx, editor, pages)
	if len(list) != 2 || list[0].MayDecide || !list[0].MayWithdraw {
		t.Fatalf("%+v", list)
	}
	list, _ = s.List(ctx, owner, pages)
	if !list[0].MayDecide || list[0].MayWithdraw {
		t.Fatalf("%+v", list)
	}
	if done, err := s.Approve(ctx, owner, w.ID); err != nil || done.Status != Approved {
		t.Fatalf("%+v %v", done, err)
	}
	// Where the rule allows it, the requester approves their own change.
	out, err = s.Edit(ctx, steward, pages, str("By Stu"), nil)
	if err != nil || len(out.Waiting) != 1 || !out.Waiting[0].SelfApproval {
		t.Fatalf("%+v %v", out, err)
	}
	if done, err := s.Approve(ctx, steward, out.Waiting[0].ID); err != nil || done.Status != Approved {
		t.Fatalf("%+v %v", done, err)
	}
	// A member of the security group changes a tag at once.
	if out, err := s.Edit(ctx, chief, pages, nil, map[string]string{"domain": "web"}); err != nil || !out.Changed || len(out.Waiting) != 0 {
		t.Fatalf("%+v %v", out, err)
	}
	// A refused field refuses the whole save: nothing changes and nothing waits.
	out, err = s.Edit(ctx, owner, pages, str("Changed"), map[string]string{})
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "rule frozen") || out.Changed {
		t.Fatalf("%+v %v", out, err)
	}
	if got, _ := reg.Get(pages); got.Comment != "By Stu" || got.Tags["domain"] != "web" {
		t.Fatalf("%+v", got)
	}
}

func TestClassRulesAndTheSecurityRole(t *testing.T) {
	s, reg, _ := ruled(t)

	// A raise waits for security, whoever asks.
	out, err := s.SetClass(ctx, editor, pages, "internal")
	if err != nil || out.Changed || len(out.Waiting) != 1 || out.Waiting[0].Field != "data_class" || *out.Waiting[0].Base != "public" || out.Waiting[0].Approver != "security" {
		t.Fatalf("%+v %v", out, err)
	}
	if _, err := s.SetClass(ctx, editor, pages, "secret"); err == nil {
		t.Fatal("an unknown class is refused before it can wait")
	}
	for _, p := range []model.Principal{owner, editor} {
		if _, err := s.Approve(ctx, p, out.Waiting[0].ID); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s approves a raise: %v", p.Ref(), err)
		}
	}
	done, err := s.Approve(ctx, guard, out.Waiting[0].ID)
	if err != nil || done.Status != Approved || *done.Current != "internal" {
		t.Fatalf("%+v %v", done, err)
	}
	if got, _ := reg.Get(pages); got.DataClass != "internal" {
		t.Fatalf("%+v", got)
	}
	out, err = s.SetClass(ctx, owner, pages, "personal")
	if err != nil || len(out.Waiting) != 1 || out.Waiting[0].SelfApproval {
		t.Fatalf("%+v %v", out, err)
	}
	if done, err := s.Approve(ctx, guard, out.Waiting[0].ID); err != nil || done.Status != Approved {
		t.Fatalf("%+v %v", done, err)
	}
	// Scenario: High-class object - a rule of the file names the tag change.
	out, err = s.Edit(ctx, owner, pages, nil, map[string]string{"domain": "sales"})
	if err != nil || out.Changed || len(out.Waiting) != 1 || out.Waiting[0].Approver != "security" || out.Waiting[0].Assignee != "group:security" || out.Waiting[0].Rule != "sensitive" {
		t.Fatalf("%+v %v", out, err)
	}
	id := out.Waiting[0].ID
	if _, err := s.Approve(ctx, editor, id); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a holder of MODIFY is not security: %v", err)
	}
	if _, err := s.Reject(ctx, editor, id, "no"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("%v", err)
	}
	// Security sees the object only if granted; this guard is in staff, which may browse.
	if done, err := s.Approve(ctx, guard, id); err != nil || done.Status != Approved {
		t.Fatalf("%+v %v", done, err)
	}
	if got, _ := reg.Get(pages); got.Tags["domain"] != "sales" {
		t.Fatalf("%+v", got)
	}
	// Refused by a rule, even for security: a raise from personal, and a lowering from confidential.
	for _, p := range []model.Principal{owner, chief} {
		if _, err := s.SetClass(ctx, p, pages, "restricted"); !errors.Is(err, ErrRefused) {
			t.Fatalf("%s: %v", p.Ref(), err)
		}
	}
	if _, err := reg.SetClass(guard, pages, "confidential"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetClass(ctx, owner, pages, "public"); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "no-lowering-here") {
		t.Fatalf("%v", err)
	}
}

func TestAnOwnersApprovalFollowsTheRules(t *testing.T) {
	s, reg, records := ruled(t)
	if _, err := reg.SetClass(owner, pages, "personal"); err != nil {
		t.Fatal(err)
	}
	// A reader's request goes to the owner, but on this class the owner's own change
	// would wait for security, so their approval passes the request on.
	r, err := s.File(ctx, reader, pages, "tag:domain", str("sales"), "Tag it")
	if err != nil {
		t.Fatal(err)
	}
	passed, err := s.Approve(ctx, owner, r.ID)
	if !errors.Is(err, ErrPassedOn) || passed.Status != Open || passed.Approver != "security" || passed.Assignee != "group:security" || passed.Rule != "sensitive" {
		t.Fatalf("%+v %v", passed, err)
	}
	if got, _ := reg.Get(pages); len(got.Tags) != 0 {
		t.Fatalf("%+v", got)
	}
	if !strings.Contains(strings.Join(*records, "\n"), "request.pass_on|user:olga|allow") {
		t.Fatalf("%v", *records)
	}
	if _, err := s.Approve(ctx, owner, r.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("%v", err)
	}
	if done, err := s.Approve(ctx, guard, r.ID); err != nil || done.Status != Approved {
		t.Fatalf("%+v %v", done, err)
	}
	// A request the rules would refuse the approver is refused, and stays open.
	if _, err := reg.Edit(guard, pages, nil, map[string]string{"domain": "web"}); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.SetClass(guard, pages, "public"); err != nil {
		t.Fatal(err)
	}
	d, err := s.File(ctx, reader, pages, "description", str("Better"), "Clearer")
	if err != nil {
		t.Fatal(err)
	}
	back, err := s.Approve(ctx, owner, d.ID)
	if !errors.Is(err, ErrRefused) || back.Status != Open {
		t.Fatalf("%+v %v", back, err)
	}
	// Scenario: an owner approves a reader's tag request - on any class it goes to security.
	r, err = s.File(ctx, reader, pages, "tag:domain", nil, "Not a web object")
	if err != nil {
		t.Fatal(err)
	}
	if passed, err := s.Approve(ctx, owner, r.ID); !errors.Is(err, ErrPassedOn) || passed.Rule != changerules.RuleFloorTag {
		t.Fatalf("%+v %v", passed, err)
	}
	if got, _ := reg.Get(pages); got.Tags["domain"] != "web" {
		t.Fatalf("%+v", got)
	}
	// A member of the security group who may change the object decides it in one step.
	r2, err := s.File(ctx, reader, pages, "tag:domain", str("sales"), "It is sales")
	if err != nil {
		t.Fatal(err)
	}
	if done, err := s.Approve(ctx, chief, r2.ID); err != nil || done.Status != Approved {
		t.Fatalf("%+v %v", done, err)
	}
}

func TestAnOlderTableGetsTheNewColumns(t *testing.T) {
	log, _ := audit.Open(":memory:")
	t.Cleanup(func() { _ = log.Close() })
	if _, err := log.DB().ExecContext(ctx, `CREATE TABLE change_requests (id INTEGER PRIMARY KEY AUTOINCREMENT,
		object TEXT NOT NULL, field TEXT NOT NULL, value TEXT, base TEXT, reason TEXT NOT NULL,
		requester TEXT NOT NULL, assignee TEXT NOT NULL, status TEXT NOT NULL, created TEXT NOT NULL,
		decided_by TEXT NOT NULL DEFAULT '', decided TEXT NOT NULL DEFAULT '', decision_reason TEXT NOT NULL DEFAULT '')`); err != nil {
		t.Fatal(err)
	}
	if _, err := log.DB().ExecContext(ctx, `INSERT INTO change_requests (object, field, value, reason, requester, assignee, status, created) VALUES ('main.web.pages', 'description', 'Old one', 'r', 'user:rob', 'user:olga', 'open', '2026-01-02T03:04:05.000000000Z')`); err != nil {
		t.Fatal(err)
	}
	s, _, _ := service(t, log, false)
	list, err := s.List(ctx, owner, pages)
	if err != nil || len(list) != 1 || list[0].Approver != "owner" || !list[0].MayDecide {
		t.Fatalf("%+v %v", list, err)
	}
	if _, _, _ = service(t, log, false); false { // a second start changes nothing
		t.Fatal()
	}
}

func TestColumnDescriptions(t *testing.T) {
	s, reg, _ := ruled(t)
	if _, err := reg.Register(model.Resource{Name: "main.web.posts", DataClass: "public", Columns: []model.Column{{Name: "title", Comment: "Title"}, {Name: "body"}}}); err != nil {
		t.Fatal(err)
	}
	const posts = "main.web.posts"
	// What would happen, without doing it.
	for name, c := range map[string]struct {
		p            model.Principal
		column, text string
		want         string
	}{
		"same":          {owner, "title", "Title", "same"},
		"apply":         {owner, "body", "The text", "apply"},
		"object, same":  {owner, "", "", "same"},
		"object, apply": {owner, "", "Posts", "apply"},
		"no column":     {owner, "nope", "x", "error"},
		"too long":      {owner, "body", strings.Repeat("x", tags.MaxDescription+1), "error"},
		"no MODIFY":     {reader, "body", "x", "error"},
	} {
		got, _, err := s.Preview(c.p, posts, c.column, c.text)
		if err != nil {
			got = "error"
		}
		if got != c.want {
			t.Errorf("%s: %s %v", name, got, err)
		}
	}
	// A holder of MODIFY describes a column; the same text again is not a change.
	if out, err := s.DescribeColumn(ctx, owner, posts, "body", "The text"); err != nil || !out.Changed {
		t.Fatalf("%+v %v", out, err)
	}
	if out, err := s.DescribeColumn(ctx, owner, posts, "body", "The text"); err != nil || out.Changed {
		t.Fatalf("%+v %v", out, err)
	}
	if _, err := s.DescribeColumn(ctx, reader, posts, "body", "x"); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("%v", err)
	}
	if _, err := s.DescribeColumn(ctx, owner, posts, "nope", "x"); !errors.Is(err, tags.ErrNoColumn) {
		t.Fatalf("%v", err)
	}
	if _, err := s.DescribeColumn(ctx, owner, posts, "body", strings.Repeat("x", tags.MaxDescription+1)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%v", err)
	}
	// A reader requests a change to a column's description; the owner approves.
	if _, err := s.File(ctx, reader, posts, "column:nope", str("x"), "y"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%v", err)
	}
	if _, err := s.File(ctx, reader, posts, "column:body", str(strings.Repeat("x", tags.MaxDescription+1)), "y"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%v", err)
	}
	r, err := s.File(ctx, reader, posts, "column:body", nil, "It says nothing")
	if err != nil || *r.Base != "The text" {
		t.Fatalf("%+v %v", r, err)
	}
	if done, err := s.Approve(ctx, owner, r.ID); err != nil || done.Status != Approved {
		t.Fatalf("%+v %v", done, err)
	}
	if got, _ := reg.Get(posts); got.Columns[1].Comment != "" || got.Columns[0].Comment != "Title" {
		t.Fatalf("%+v", got)
	}
	// On a sensitive class the same change waits for security; a rule can refuse it.
	if _, err := reg.SetClass(owner, posts, "personal"); err != nil {
		t.Fatal(err)
	}
	if got, who, _ := s.Preview(owner, posts, "body", "x"); got != "wait" || who != "security" {
		t.Fatal(got, who)
	}
	out, err := s.DescribeColumn(ctx, owner, posts, "body", "Text")
	if err != nil || out.Changed || len(out.Waiting) != 1 || out.Waiting[0].Field != "column:body" {
		t.Fatalf("%+v %v", out, err)
	}
	if done, err := s.Approve(ctx, guard, out.Waiting[0].ID); err != nil || *done.Current != "Text" {
		t.Fatalf("%+v %v", done, err)
	}
	if _, err := reg.SetClass(guard, posts, "public"); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Edit(owner, posts, nil, map[string]string{"domain": "web"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DescribeColumn(ctx, owner, posts, "body", "Other"); !errors.Is(err, ErrRefused) {
		t.Fatalf("%v", err)
	}
}
