package changerules

import (
	"errors"
	"strings"
	"testing"

	"github.com/sanyaden/ostrog/internal/model"
)

var classes = []string{"public", "internal", "personal", "confidential"}

const good = `version: 1
rules:
  - name: agents-wait
    actor: {kinds: [agent, service]}
    outcome: wait
    approver: owner
  - name: sensitive-tags
    actions: [tag]
    classes: [personal, confidential]
    outcome: wait
    approver: security
  - name: stewards-describe-reference-data
    actions: [description]
    tags: {domain: reference}
    types: [table]
    actor: {groups_any: [stewards], owner: false}
    outcome: wait
    approver: owner
    self_approval: true
  - name: small-edits
    actions: [description]
    outcome: apply
  - name: no-deletes-of-confidential
    actions: [delete]
    classes: [confidential]
    outcome: refuse
  - name: deletes-wait
    actions: [delete]
    outcome: wait
    approver: owner
tests:
  - name: Small change by a permitted person
    change: {action: description, class: internal, actor: {kind: person}}
    expect: {outcome: apply, rule: small-edits}
  - name: Sensitive change
    change: {action: delete, class: internal, actor: {kind: person, owner: true}}
    expect: {outcome: wait, approver: owner, rule: deletes-wait}
  - name: High-class object
    change: {action: tag, class: confidential, actor: {kind: person}}
    expect: {outcome: wait, approver: security}
  - name: Agent as actor
    change: {action: description, class: public, actor: {kind: agent}}
    expect: {outcome: wait, approver: owner, rule: agents-wait}
  - name: No rule matches
    change: {action: grant, class: public, actor: {kind: person}}
    expect: {outcome: wait, approver: owner}
  - name: steward
    change: {action: description, class: public, type: table, tags: {domain: reference}, actor: {kind: person, groups: [staff, stewards]}}
    expect: {outcome: wait, approver: owner, self_approval: true}
  - name: refused
    change: {action: delete, class: confidential, actor: {kind: person}}
    expect: {outcome: refuse}
  - name: floor
    change: {action: class_lower, class: internal, actor: {kind: person}}
    expect: {outcome: wait, approver: security}
  - name: a tag on a lower class
    change: {action: tag, class: internal, actor: {kind: person, owner: true}}
    expect: {outcome: wait, approver: security}
  - name: a raise
    change: {action: class_raise, class: internal, actor: {kind: person, owner: true}}
    expect: {outcome: wait, approver: security}
`

func TestEveryChangeIsClassifiedByRules(t *testing.T) {
	set, err := Parse([]byte(good), classes)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Version()) != 12 || len(set.Rules()) != 6 {
		t.Fatalf("%s %d", set.Version(), len(set.Rules()))
	}
	person := Actor{Kind: ActorPerson}
	for name, c := range map[string]struct {
		change Change
		want   Decision
	}{
		"Scenario: Small change by a permitted person": {Change{Action: ActionDescription, Class: "public", Actor: person}, Decision{Outcome: Apply, Rule: "small-edits"}},
		"Scenario: Sensitive change":                   {Change{Action: ActionDelete, Class: "public", Actor: person}, Decision{Outcome: Wait, Approver: ApproverOwner, Rule: "deletes-wait"}},
		"Scenario: High-class object":                  {Change{Action: ActionTag, Class: "personal", Actor: person}, Decision{Outcome: Wait, Approver: ApproverSecurity, Rule: "sensitive-tags"}},
		"Scenario: a holder of MODIFY changes a tag":   {Change{Action: ActionTag, Class: "internal", Actor: person}, Decision{Outcome: Wait, Approver: ApproverSecurity, Rule: RuleFloorTag}},
		"Scenario: the owner raises a class":           {Change{Action: ActionClassRaise, Class: "internal", Actor: Actor{Kind: ActorPerson, Owner: true}}, Decision{Outcome: Wait, Approver: ApproverSecurity, Rule: RuleFloorRaise}},
		"Scenario: an agent or a service":              {Change{Action: ActionTag, Class: "public", Actor: Actor{Kind: ActorAgent}}, Decision{Outcome: Wait, Approver: ApproverSecurity, Rule: RuleFloorTag}},
		"Scenario: Agent as actor":                     {Change{Action: ActionDescription, Class: "public", Actor: Actor{Kind: ActorAgent}}, Decision{Outcome: Wait, Approver: ApproverOwner, Rule: "agents-wait"}},
		"Scenario: No rule matches":                    {Change{Action: ActionOwner, Class: "public", Actor: person}, Decision{Outcome: Wait, Approver: ApproverOwner, Rule: RuleDefault}},
		"the owner is not matched by owner: false": {Change{Action: ActionDescription, Class: "public", Type: "table", Tags: map[string]string{"domain": "reference"}, Actor: Actor{Kind: ActorPerson, Groups: []string{"stewards"}, Owner: true}},
			Decision{Outcome: Apply, Rule: "small-edits"}},
		"another type is not matched": {Change{Action: ActionDescription, Class: "public", Type: "view", Tags: map[string]string{"domain": "reference"}, Actor: Actor{Kind: ActorPerson, Groups: []string{"stewards"}}},
			Decision{Outcome: Apply, Rule: "small-edits"}},
		"another group is not matched": {Change{Action: ActionDescription, Class: "public", Type: "table", Tags: map[string]string{"domain": "reference"}, Actor: Actor{Kind: ActorPerson, Groups: []string{"staff"}}},
			Decision{Outcome: Apply, Rule: "small-edits"}},
		"another tag is not matched": {Change{Action: ActionDescription, Class: "public", Type: "table", Tags: map[string]string{"domain": "sales"}, Actor: Actor{Kind: ActorPerson, Groups: []string{"stewards"}}},
			Decision{Outcome: Apply, Rule: "small-edits"}},
	} {
		if got := set.Evaluate(c.change); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

func TestBuiltInFloor(t *testing.T) {
	// Scenario: Rule tries to relax the floor - refused at load with a message naming the rule.
	for _, rule := range []string{
		"{name: quick-lowering, actions: [class_lower], outcome: apply}",
		"{name: quick-lowering, actions: [description, class_lower], outcome: wait, approver: owner}",
		"{name: quick-lowering, actions: [tag], outcome: apply}",
		"{name: quick-lowering, actions: [tag], outcome: wait, approver: owner}",
		"{name: quick-lowering, actions: [class_raise], outcome: apply}",
		"{name: quick-lowering, actions: [class_raise], outcome: wait, approver: owner}",
	} {
		_, err := Parse([]byte("version: 1\nrules:\n  - "+rule+"\n"), classes)
		if err == nil || !strings.Contains(err.Error(), `"quick-lowering" relaxes a built-in rule`) {
			t.Fatalf("%s: %v", rule, err)
		}
	}
	// A rule that matches every action cannot relax it either.
	set, err := Parse([]byte(`version: 1
rules:
  - {name: all-at-once, outcome: apply}
tests:
  - change: {action: description, actor: {kind: person}}
    expect: {outcome: apply}
`), classes)
	if err != nil {
		t.Fatal(err)
	}
	for action, rule := range map[string]string{ActionClassLower: RuleFloor, ActionClassRaise: RuleFloorRaise, ActionTag: RuleFloorTag} {
		if got := set.Evaluate(Change{Action: action, Actor: Actor{Kind: ActorPerson}}); got != (Decision{Outcome: Wait, Approver: ApproverSecurity, Rule: rule}) {
			t.Fatalf("%s: %s", action, got)
		}
		if !Floored(action) {
			t.Fatal(action)
		}
	}
	if Floored(ActionDescription) || Floored(ActionDelete) {
		t.Fatal("only a class and a tag are decided by security in the rules")
	}
	// Refusing a lowering, or leaving it to security, is not a relaxation.
	set, err = Parse([]byte(`version: 1
rules:
  - {name: frozen, actions: [class_lower], classes: [confidential], outcome: refuse}
  - {name: lowering, actions: [class_lower], outcome: wait, approver: security}
  - {name: no-tags-by-agents, actions: [tag, class_raise], actor: {kinds: [agent]}, outcome: refuse}
tests:
  - change: {action: tag, actor: {kind: agent}}
    expect: {outcome: refuse, rule: no-tags-by-agents}
  - change: {action: class_lower, class: confidential, actor: {kind: person}}
    expect: {outcome: refuse, rule: frozen}
  - change: {action: class_lower, class: internal, actor: {kind: person}}
    expect: {outcome: wait, approver: security, rule: lowering}
`), classes)
	if err != nil || set.Evaluate(Change{Action: ActionClassLower, Class: "confidential"}).Outcome != Refuse {
		t.Fatalf("%v", err)
	}
	if got := BuiltIn().Evaluate(Change{Action: ActionClassLower, Actor: Actor{Kind: ActorPerson}}); got.Rule != RuleFloor {
		t.Fatalf("%s", got)
	}
}

func TestRulesAreTestedConfiguration(t *testing.T) {
	for name, c := range map[string]struct{ src, want string }{
		"yaml":           {"version: [", "parse"},
		"unknown field":  {"version: 1\nrulez: []\n", "parse"},
		"version":        {"version: 2\n", "version must be 1"},
		"name":           {"version: 1\nrules:\n  - {name: Bad Name, outcome: apply}\n", "the name"},
		"twice":          {"version: 1\nrules:\n  - {name: a, outcome: apply}\n  - {name: a, outcome: apply}\n", "defined twice"},
		"action":         {"version: 1\nrules:\n  - {name: a, actions: [rename], outcome: apply}\n", `unknown action "rename"`},
		"class":          {"version: 1\nrules:\n  - {name: a, classes: [secret], outcome: apply}\n", `unknown data class "secret"`},
		"kind":           {"version: 1\nrules:\n  - {name: a, actor: {kinds: [robot]}, outcome: apply}\n", "unknown actor kind"},
		"outcome":        {"version: 1\nrules:\n  - {name: a, outcome: maybe}\n", "apply, wait or refuse"},
		"approver":       {"version: 1\nrules:\n  - {name: a, outcome: wait, approver: operators}\n", "owner or security"},
		"stray approver": {"version: 1\nrules:\n  - {name: a, outcome: apply, approver: owner}\n", "only a rule whose outcome is wait"},
		"failing test":   {"version: 1\nrules:\n  - {name: a, outcome: apply}\ntests:\n  - name: t\n    change: {action: description, actor: {kind: person}}\n    expect: {outcome: refuse}\n", `test "t": expected refuse by rule a, got apply by rule a`},
		"bad test":       {"version: 1\nrules:\n  - {name: a, outcome: apply}\ntests:\n  - change: {action: tag, actor: {kind: robot}}\n    expect: {outcome: apply}\n", "test 1: a change needs"},
		"untested rule":  {"version: 1\nrules:\n  - {name: a, outcome: apply}\n", `rule "a" is not exercised`},
		"too large":      {strings.Repeat("#", MaxSourceBytes+1), "larger than"},
	} {
		if _, err := Parse([]byte(c.src), classes); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestStoreKeepsTheSetInForce(t *testing.T) {
	s := NewStore(classes)
	if s.Current().Version() != "built-in" {
		t.Fatal(s.Current().Version())
	}
	set, err := s.ApplyIf([]byte(good), nil)
	if err != nil || s.Current() != set {
		t.Fatal(err)
	}
	// Scenario: Failing test - the reload is refused and the previous set stays in force.
	if _, err := s.ApplyIf([]byte(strings.Replace(good, "expect: {outcome: apply, rule: small-edits}", "expect: {outcome: refuse}", 1)), nil); err == nil || s.Current() != set {
		t.Fatalf("%v", err)
	}
	if _, err := s.ApplyIf([]byte(good), func(*Set) error { return errors.New("no audit") }); err == nil || s.Current() != set {
		t.Fatalf("%v", err)
	}
	if _, err := s.ApplyIf([]byte(good), func(*Set) error { return nil }); err != nil || s.Current() == set {
		t.Fatalf("%v", err)
	}
}

func TestActorOfAndTheBuiltInSet(t *testing.T) {
	user := model.Principal{ID: "ann", Kind: model.KindUser, Groups: []string{"staff"}}
	sp := model.Principal{ID: "etl", Kind: model.KindServicePrincipal}
	agent := model.Principal{ID: "bot", Kind: model.KindServicePrincipal, OnBehalfOf: &user}
	if a := ActorOf(user, true); a.Kind != ActorPerson || !a.Owner || a.Groups[0] != "staff" {
		t.Fatalf("%+v", a)
	}
	if ActorOf(sp, false).Kind != ActorService || ActorOf(agent, false).Kind != ActorAgent {
		t.Fatal("kinds")
	}
	b := BuiltIn()
	if got := b.Evaluate(Change{Action: ActionDescription, Actor: ActorOf(user, false)}); got.Outcome != Apply {
		t.Fatalf("%s", got)
	}
	for _, a := range []string{ActionTag, ActionClassRaise, ActionClassLower} {
		if got := b.Evaluate(Change{Action: a, Actor: ActorOf(user, true)}); got.Outcome != Wait || got.Approver != ApproverSecurity {
			t.Fatalf("%s: %s", a, got)
		}
	}
	if got := b.Evaluate(Change{Action: ActionDescription, Actor: ActorOf(agent, false)}); got.Outcome != Wait || got.Approver != ApproverOwner {
		t.Fatalf("%s", got)
	}
	if got := (Decision{Outcome: Wait, Approver: "owner", Rule: "r", SelfApproval: true}).String(); got != "wait for owner (self-approval) by rule r" {
		t.Fatal(got)
	}
}
