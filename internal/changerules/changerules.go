// Package changerules decides, by configured rules, whether a change to an object that
// the actor is permitted to make applies at once, waits for approval, or is refused.
// Rules never widen rights: the privilege check comes first and is not part of a rule.
package changerules

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"sync/atomic"

	"gopkg.in/yaml.v3"

	"github.com/sanyaden/ostrog/internal/model"
)

// Kinds of change a rule can match.
const (
	ActionDescription = "description"
	ActionTag         = "tag"
	ActionClassRaise  = "class_raise"
	ActionClassLower  = "class_lower"
	ActionOwner       = "owner"
	ActionRetention   = "retention"
	ActionGrant       = "grant"
	ActionUpload      = "upload"
	ActionDelete      = "delete"
	ActionRestore     = "restore"
)

var actions = map[string]bool{
	ActionDescription: true, ActionTag: true, ActionClassRaise: true, ActionClassLower: true, ActionOwner: true,
	ActionRetention: true, ActionGrant: true, ActionUpload: true, ActionDelete: true, ActionRestore: true,
}

// Kinds of actor.
const (
	ActorPerson  = "person"  // a user acting directly
	ActorService = "service" // a service principal acting for itself
	ActorAgent   = "agent"   // a service principal acting for a user
)

var actorKinds = map[string]bool{ActorPerson: true, ActorService: true, ActorAgent: true}

// What a rule decides.
const (
	Apply  = "apply"  // the change applies at once
	Wait   = "wait"   // the change waits for approval by the approver role
	Refuse = "refuse" // the change is refused
)

// Roles that approve a waiting change.
const (
	ApproverOwner    = "owner"    // a holder of MODIFY on the object
	ApproverSecurity = "security" // a member of the security group
)

// Names of the outcomes that no rule produced.
const (
	RuleDefault = "(no rule matched)" // a change no rule matches waits for the owner
	// The built-in floor: what security decides whatever the rules say.
	RuleFloor      = "(lowering a class waits for security)"
	RuleFloorRaise = "(raising a class waits for security)"
	RuleFloorTag   = "(a governed tag waits for security)"
	// RuleFloorDelete names the built-in rule for deleting a file of a protected class.
	// It is applied where files are deleted; rule files do not decide deletions yet.
	RuleFloorDelete = "(deleting a file of the two highest classes waits for security)"
)

// floor names the built-in rule for the kinds of change that only security decides.
var floor = map[string]string{ActionClassLower: RuleFloor, ActionClassRaise: RuleFloorRaise, ActionTag: RuleFloorTag}

// Floored reports whether only security decides this kind of change.
func Floored(action string) bool { return floor[action] != "" }

// relaxes reports whether an outcome is weaker than the floor allows: anything but a
// refusal or a wait for security.
func relaxes(outcome, approver string) bool {
	return outcome != Refuse && (outcome != Wait || approver != ApproverSecurity)
}

// ActorMatch selects actors. Every field that is set must match.
type ActorMatch struct {
	Kinds     []string `yaml:"kinds,omitempty" json:"kinds,omitempty"`
	GroupsAny []string `yaml:"groups_any,omitempty" json:"groups_any,omitempty"`
	// Owner, when set, matches only the object's owner (true) or only others (false).
	Owner *bool `yaml:"owner,omitempty" json:"owner,omitempty"`
}

// Rule is one rule. Every field of the match that is set must match.
type Rule struct {
	Name        string            `yaml:"name" json:"name"`
	Description string            `yaml:"description,omitempty" json:"description,omitempty"`
	Actions     []string          `yaml:"actions,omitempty" json:"actions,omitempty"`
	Classes     []string          `yaml:"classes,omitempty" json:"classes,omitempty"`
	Tags        map[string]string `yaml:"tags,omitempty" json:"tags,omitempty"`
	Types       []string          `yaml:"types,omitempty" json:"types,omitempty"`
	Actor       ActorMatch        `yaml:"actor,omitempty" json:"actor,omitempty"`
	Outcome     string            `yaml:"outcome" json:"outcome"`
	Approver    string            `yaml:"approver,omitempty" json:"approver,omitempty"`
	// SelfApproval lets the requester approve their own waiting change when they hold
	// the approver role. Without it someone else in that role has to.
	SelfApproval bool `yaml:"self_approval,omitempty" json:"self_approval,omitempty"`
}

// Actor is who asks for a change.
type Actor struct {
	Kind   string   `yaml:"kind" json:"kind"`
	Groups []string `yaml:"groups,omitempty" json:"groups,omitempty"`
	Owner  bool     `yaml:"owner,omitempty" json:"owner,omitempty"`
}

// Change describes a change for evaluation: what is done, to what, by whom.
type Change struct {
	Action string            `yaml:"action" json:"action"`
	Class  string            `yaml:"class,omitempty" json:"class,omitempty"`
	Tags   map[string]string `yaml:"tags,omitempty" json:"tags,omitempty"`
	Type   string            `yaml:"type,omitempty" json:"type,omitempty"`
	Actor  Actor             `yaml:"actor" json:"actor"`
}

// Decision is the outcome for one change and the rule that produced it.
type Decision struct {
	Outcome      string `yaml:"outcome" json:"outcome"`
	Approver     string `yaml:"approver,omitempty" json:"approver,omitempty"`
	Rule         string `yaml:"rule,omitempty" json:"rule,omitempty"`
	SelfApproval bool   `yaml:"self_approval,omitempty" json:"self_approval,omitempty"`
}

// Test is a described change and the outcome the rules must give it.
type Test struct {
	Name   string   `yaml:"name" json:"name"`
	Change Change   `yaml:"change" json:"change"`
	Expect Decision `yaml:"expect" json:"expect"`
}

// File is the on-disk document.
type File struct {
	Version int    `yaml:"version"`
	Rules   []Rule `yaml:"rules"`
	Tests   []Test `yaml:"tests"`
}

// Set is a validated, immutable rule set.
type Set struct {
	rules   []Rule
	version string
}

// Version identifies the set (a hash of its source), or "built-in".
func (s *Set) Version() string { return s.version }

// Rules returns the rules in evaluation order.
func (s *Set) Rules() []Rule { return append([]Rule(nil), s.rules...) }

// BuiltIn is the set in force when no rule file is configured. It keeps a deployment
// without rules usable: a person who holds MODIFY changes descriptions at once. A change
// of class or of a governed tag waits for security; everything else waits for the owner.
func BuiltIn() *Set {
	return &Set{version: "built-in", rules: []Rule{{
		Name:    "built-in-direct-edits",
		Actions: []string{ActionDescription},
		Actor:   ActorMatch{Kinds: []string{ActorPerson}},
		Outcome: Apply,
	}}}
}

// ActorOf describes p for the rules. owner says whether p owns the object.
func ActorOf(p model.Principal, owner bool) Actor {
	a := Actor{Kind: ActorPerson, Groups: p.Groups, Owner: owner}
	switch {
	case p.OnBehalfOf != nil:
		a.Kind = ActorAgent
	case p.Kind != model.KindUser:
		a.Kind = ActorService
	}
	return a
}

func in(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (r Rule) matches(c Change) bool {
	if len(r.Actions) > 0 && !in(r.Actions, c.Action) {
		return false
	}
	if len(r.Classes) > 0 && !in(r.Classes, c.Class) {
		return false
	}
	if len(r.Types) > 0 && !in(r.Types, c.Type) {
		return false
	}
	for k, v := range r.Tags {
		if c.Tags[k] != v {
			return false
		}
	}
	if len(r.Actor.Kinds) > 0 && !in(r.Actor.Kinds, c.Actor.Kind) {
		return false
	}
	if len(r.Actor.GroupsAny) > 0 {
		member := false
		for _, g := range c.Actor.Groups {
			member = member || in(r.Actor.GroupsAny, g)
		}
		if !member {
			return false
		}
	}
	return r.Actor.Owner == nil || *r.Actor.Owner == c.Actor.Owner
}

// Evaluate returns the outcome of the first rule that matches c. A change no rule
// matches waits for the owner. Whatever the rules say, a change of class, up or down,
// and a change of a governed tag are never applied at once and never wait for anyone
// but security.
func (s *Set) Evaluate(c Change) Decision {
	d := Decision{Outcome: Wait, Approver: ApproverOwner, Rule: RuleDefault}
	for _, r := range s.rules {
		if r.matches(c) {
			d = Decision{Outcome: r.Outcome, Approver: r.Approver, Rule: r.Name, SelfApproval: r.SelfApproval}
			break
		}
	}
	if name := floor[c.Action]; name != "" && relaxes(d.Outcome, d.Approver) {
		return Decision{Outcome: Wait, Approver: ApproverSecurity, Rule: name}
	}
	return d
}

var ruleName = regexp.MustCompile(`^[a-z0-9][a-z0-9_.\-]{0,63}$`)

// MaxSourceBytes bounds a rule document.
const MaxSourceBytes = 1 << 20

// Parse validates a rule document and runs its tests. It returns a usable Set only if
// the document is valid, no rule relaxes the built-in floor, every test passes and every
// rule is exercised by at least one test. classes are the data classes in use.
func Parse(src []byte, classes []string) (*Set, error) {
	if len(src) > MaxSourceBytes {
		return nil, fmt.Errorf("the rule document is larger than %d bytes", MaxSourceBytes)
	}
	var f File
	dec := yaml.NewDecoder(bytes.NewReader(src))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if f.Version != 1 {
		bad("version must be 1, got %d", f.Version)
	}
	seen := map[string]bool{}
	for i, r := range f.Rules {
		where := fmt.Sprintf("rule %q", r.Name)
		switch {
		case !ruleName.MatchString(r.Name):
			bad("rule %d: the name %q must be lower-case letters, digits, '.', '_' or '-'", i+1, r.Name)
			continue
		case seen[r.Name]:
			bad("%s is defined twice", where)
		}
		seen[r.Name] = true
		for _, a := range r.Actions {
			if !actions[a] {
				bad("%s: unknown action %q", where, a)
			}
		}
		for _, c := range r.Classes {
			if !in(classes, c) {
				bad("%s: unknown data class %q", where, c)
			}
		}
		for _, k := range r.Actor.Kinds {
			if !actorKinds[k] {
				bad("%s: unknown actor kind %q (person, service or agent)", where, k)
			}
		}
		switch r.Outcome {
		case Apply, Refuse:
			if r.Approver != "" || r.SelfApproval {
				bad("%s: only a rule whose outcome is wait names an approver", where)
			}
		case Wait:
			if r.Approver != ApproverOwner && r.Approver != ApproverSecurity {
				bad("%s: a waiting change is approved by owner or security, not %q", where, r.Approver)
			}
		default:
			bad("%s: the outcome must be apply, wait or refuse, not %q", where, r.Outcome)
		}
		// The floor: a rule that names a change of class or of a tag may only refuse it
		// or leave it to security.
		for _, a := range r.Actions {
			if Floored(a) && relaxes(r.Outcome, r.Approver) {
				bad("%s relaxes a built-in rule: %s always waits for security", where, a)
			}
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	sum := sha256.Sum256(src)
	set := &Set{rules: f.Rules, version: hex.EncodeToString(sum[:])[:12]}
	used := map[string]bool{}
	for i, t := range f.Tests {
		where := fmt.Sprintf("test %q", t.Name)
		if t.Name == "" {
			where = fmt.Sprintf("test %d", i+1)
		}
		if !actions[t.Change.Action] || !actorKinds[t.Change.Actor.Kind] {
			bad("%s: a change needs a known action and actor kind", where)
			continue
		}
		got := set.Evaluate(t.Change)
		used[got.Rule] = true
		want := t.Expect
		if want.Rule == "" {
			want.Rule = got.Rule // a test may leave the rule out
		}
		if got != want {
			bad("%s: expected %s, got %s", where, want, got)
		}
	}
	var unused []string
	for _, r := range f.Rules {
		if !used[r.Name] {
			unused = append(unused, r.Name)
		}
	}
	sort.Strings(unused)
	for _, n := range unused {
		bad("rule %q is not exercised by any test", n)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return set, nil
}

// String describes a decision for messages.
func (d Decision) String() string {
	s := d.Outcome
	if d.Approver != "" {
		s += " for " + d.Approver
	}
	if d.SelfApproval {
		s += " (self-approval)"
	}
	return s + " by rule " + d.Rule
}

// Store holds the rule set in force.
type Store struct {
	cur     atomic.Pointer[Set]
	classes []string
}

// NewStore returns a store with the built-in set in force.
func NewStore(classes []string) *Store {
	s := &Store{classes: classes}
	s.cur.Store(BuiltIn())
	return s
}

// Current returns the set in force.
func (s *Store) Current() *Set { return s.cur.Load() }

// ApplyIf validates src and, if record accepts the new set, puts it in force. An
// invalid document, or one record refuses, leaves the set in force as it was.
func (s *Store) ApplyIf(src []byte, record func(*Set) error) (*Set, error) {
	set, err := Parse(src, s.classes)
	if err != nil {
		return nil, err
	}
	if record != nil {
		if err := record(set); err != nil {
			return nil, err
		}
	}
	s.cur.Store(set)
	return set, nil
}

// For evaluates one kind of change to res by p under the set in force. owner says
// whether p owns the object. Every path asks here, so every path gets the same answer.
func (s *Store) For(p model.Principal, owner bool, res model.Resource, action string) Decision {
	return s.Current().Evaluate(Change{Action: action, Class: res.DataClass, Tags: res.Tags, Type: res.Type, Actor: ActorOf(p, owner)})
}
