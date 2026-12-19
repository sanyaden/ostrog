// Package policy evaluates attribute-based access policies kept as code
// (spec: abac-policies, row-column-enforcement).
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"

	"gopkg.in/yaml.v3"

	"github.com/sanyaden/ostrog/internal/model"
)

// Effect is what a matching policy does.
type Effect string

// Effects.
const (
	EffectDeny      Effect = "deny"
	EffectRowFilter Effect = "row_filter"
	EffectMask      Effect = "mask"
)

// Match selects the objects (and, for masks, the columns) a policy applies to.
// Every field that is set must match.
type Match struct {
	DataClasses  []string          `yaml:"data_classes,omitempty" json:"data_classes,omitempty"`
	MinDataClass string            `yaml:"min_data_class,omitempty" json:"min_data_class,omitempty"`
	Tags         map[string]string `yaml:"tags,omitempty" json:"tags,omitempty"`
	ColumnTags   map[string]string `yaml:"column_tags,omitempty" json:"column_tags,omitempty"`
	Types        []string          `yaml:"types,omitempty" json:"types,omitempty"`
	Names        []string          `yaml:"names,omitempty" json:"names,omitempty"` // glob patterns on the full name
}

// Unless exempts principals from a policy. Any field that matches exempts.
type Unless struct {
	GroupsAny  []string          `yaml:"groups_any,omitempty" json:"groups_any,omitempty"`
	Principals []string          `yaml:"principals,omitempty" json:"principals,omitempty"` // typed: user:ID or sp:ID
	Kinds      []model.Kind      `yaml:"kinds,omitempty" json:"kinds,omitempty"`
	Attributes map[string]string `yaml:"attributes,omitempty" json:"attributes,omitempty"`
}

// Policy is one rule.
type Policy struct {
	ID          string `yaml:"id" json:"id"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
	Match       Match  `yaml:"match" json:"match"`
	Effect      Effect `yaml:"effect" json:"effect"`
	Unless      Unless `yaml:"unless,omitempty" json:"unless,omitempty"`
	RowFilter   string `yaml:"row_filter,omitempty" json:"row_filter,omitempty"`
	Mask        string `yaml:"mask,omitempty" json:"mask,omitempty"`
}

// Expect is the expected decision of a test case.
type Expect struct {
	Allow      bool              `yaml:"allow" json:"allow"`
	RowFilters []string          `yaml:"row_filters,omitempty" json:"row_filters,omitempty"`
	Masks      map[string]string `yaml:"masks,omitempty" json:"masks,omitempty"`
	// Policies, when set, lists the ids that must have produced the decision.
	Policies []string `yaml:"policies,omitempty" json:"policies,omitempty"`
}

// TestCase is a policy test shipped with the policy file.
type TestCase struct {
	Name      string          `yaml:"name" json:"name"`
	Principal model.Principal `yaml:"principal" json:"principal"`
	Resource  model.Resource  `yaml:"resource" json:"resource"`
	Columns   []string        `yaml:"columns,omitempty" json:"columns,omitempty"`
	Expect    Expect          `yaml:"expect" json:"expect"`
}

// File is the on-disk policy document.
type File struct {
	Version  int        `yaml:"version" json:"version"`
	Policies []Policy   `yaml:"policies" json:"policies"`
	Tests    []TestCase `yaml:"tests" json:"tests"`
}

// Decision is the result of evaluating policies for one request.
type Decision struct {
	Allow      bool              `json:"allow"`
	RowFilters []string          `json:"row_filters,omitempty"`
	Masks      map[string]string `json:"masks,omitempty"`
	// Policies lists the ids of the policies that produced the decision.
	Policies []string `json:"policies,omitempty"`
	// Matched explains, per policy, which attributes of the object matched.
	Matched []string `json:"matched,omitempty"`
	Reason  string   `json:"reason,omitempty"`
}

// Set is a validated, immutable policy set.
type Set struct {
	policies []Policy
	ladder   model.Ladder
	version  string
}

// Version identifies the policy set (a hash of its source).
func (s *Set) Version() string { return s.version }

// Policies returns the policies in evaluation order.
func (s *Set) Policies() []Policy { return append([]Policy(nil), s.policies...) }

var (
	placeholder      = regexp.MustCompile(`\$\{([^}]*)\}`)
	validPlaceholder = regexp.MustCompile(`^principal\.(id|attr\.[A-Za-z0-9_\-]+)$`)
	policyID         = regexp.MustCompile(`^[a-z0-9][a-z0-9_.\-]{0,63}$`)
)

// MaxSourceBytes bounds a policy document.
const MaxSourceBytes = 4 << 20

// Parse validates a policy document and runs its tests. It returns a usable Set only if
// the schema is valid, every test passes and every policy is exercised by at least one test.
func Parse(src []byte, ladder model.Ladder) (*Set, error) {
	if len(src) > MaxSourceBytes {
		return nil, fmt.Errorf("policy document is larger than %d bytes", MaxSourceBytes)
	}
	if len(ladder) == 0 {
		ladder = model.DefaultLadder
	}
	var f File
	dec := yaml.NewDecoder(bytes.NewReader(src))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	var errs []error
	if f.Version != 1 {
		errs = append(errs, fmt.Errorf("version must be 1, got %d", f.Version))
	}
	seen := map[string]bool{}
	for i, p := range f.Policies {
		where := fmt.Sprintf("policy %d (%s)", i, p.ID)
		fail := func(format string, a ...any) {
			errs = append(errs, fmt.Errorf(where+": "+format, a...))
		}
		if !policyID.MatchString(p.ID) {
			fail("id must be 1 to 64 characters of a-z, 0-9, '_', '.', '-' and start with a letter or digit")
		} else if seen[p.ID] {
			fail("duplicate id")
		}
		seen[p.ID] = true
		switch p.Effect {
		case EffectDeny:
			if p.RowFilter != "" || p.Mask != "" {
				fail("a deny policy takes no row_filter or mask")
			}
		case EffectRowFilter:
			if strings.TrimSpace(p.RowFilter) == "" {
				fail("row_filter is required")
			}
			if p.Mask != "" || len(p.Match.ColumnTags) > 0 {
				fail("a row_filter policy takes no mask or match.column_tags")
			}
		case EffectMask:
			if strings.TrimSpace(p.Mask) == "" || len(p.Match.ColumnTags) == 0 {
				fail("mask and match.column_tags are required")
			}
			if p.RowFilter != "" {
				fail("a mask policy takes no row_filter")
			}
		default:
			fail("unknown effect %q", p.Effect)
		}
		for _, c := range p.Match.DataClasses {
			if err := ladder.Check(c); err != nil {
				fail("%v", err)
			}
		}
		if p.Match.MinDataClass != "" {
			if err := ladder.Check(p.Match.MinDataClass); err != nil {
				fail("%v", err)
			}
		}
		for _, g := range p.Match.Names {
			if _, err := path.Match(g, ""); err != nil {
				fail("bad name pattern %q", g)
			}
		}
		for _, g := range p.Unless.GroupsAny {
			if !model.ValidID(g) {
				fail("unless.groups_any: invalid group %q", g)
			}
		}
		for _, ref := range p.Unless.Principals {
			if r, err := model.ParseRef(ref); err != nil || r.Kind == model.KindGroup {
				fail("unless.principals: %q must be user:ID or sp:ID", ref)
			}
		}
		for _, k := range p.Unless.Kinds {
			if k != model.KindUser && k != model.KindServicePrincipal {
				fail("unless.kinds: unknown kind %q", k)
			}
		}
		for _, m := range placeholder.FindAllStringSubmatch(p.RowFilter+" "+p.Mask, -1) {
			if !validPlaceholder.MatchString(m[1]) && !(m[1] == "column" && p.Effect == EffectMask) {
				fail("unknown placeholder ${%s}", m[1])
			}
		}
		if strings.Contains(p.RowFilter, "${column}") {
			fail("${column} is only available in masks")
		}
	}
	if len(f.Policies) > 0 && len(f.Tests) == 0 {
		errs = append(errs, errors.New("a policy file must include test cases"))
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	sum := sha256.Sum256(src)
	s := &Set{policies: f.Policies, ladder: ladder, version: hex.EncodeToString(sum[:])[:12]}
	exercised := map[string]bool{}
	for i, tc := range f.Tests {
		name := tc.Name
		if name == "" {
			name = fmt.Sprintf("#%d", i)
		}
		if tc.Resource.DataClass != "" {
			if err := ladder.Check(tc.Resource.DataClass); err != nil {
				errs = append(errs, fmt.Errorf("test %q: %w", name, err))
				continue
			}
		}
		got := s.Decide(tc.Principal, tc.Resource, tc.Columns)
		for _, id := range got.Policies {
			exercised[id] = true
		}
		if msg := compare(got, tc.Expect); msg != "" {
			errs = append(errs, fmt.Errorf("test %q: %s", name, msg))
		}
	}
	for _, p := range f.Policies {
		if !exercised[p.ID] {
			errs = append(errs, fmt.Errorf("policy %s is not exercised by any test", p.ID))
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return s, nil
}

func sorted(xs []string) []string {
	out := append([]string(nil), xs...)
	sort.Strings(out)
	return out
}

func compare(got Decision, want Expect) string {
	if got.Allow != want.Allow {
		return fmt.Sprintf("allow = %v, want %v (%s)", got.Allow, want.Allow, got.Reason)
	}
	if len(want.Policies) > 0 && strings.Join(sorted(got.Policies), "\x00") != strings.Join(sorted(want.Policies), "\x00") {
		return fmt.Sprintf("policies = %q, want %q", sorted(got.Policies), sorted(want.Policies))
	}
	if !want.Allow {
		return ""
	}
	if gf, wf := sorted(got.RowFilters), sorted(want.RowFilters); strings.Join(gf, "\x00") != strings.Join(wf, "\x00") {
		return fmt.Sprintf("row_filters = %q, want %q", gf, wf)
	}
	if len(got.Masks) != len(want.Masks) {
		return fmt.Sprintf("masks = %v, want %v", got.Masks, want.Masks)
	}
	for k, v := range want.Masks {
		if got.Masks[k] != v {
			return fmt.Sprintf("masks = %v, want %v", got.Masks, want.Masks)
		}
	}
	return ""
}

// Decide evaluates the set for principal p reading columns of r. Empty columns means all
// registered columns. An agent acting for a user is allowed only if both are allowed;
// filters and masks of both apply.
func (s *Set) Decide(p model.Principal, r model.Resource, columns []string) Decision {
	if p.OnBehalfOf == nil {
		return s.decideOne(p, r, columns, p)
	}
	agent := p
	agent.OnBehalfOf = nil
	user := *p.OnBehalfOf
	user.OnBehalfOf = nil
	// Exemptions are checked against each principal's own groups, but placeholders in
	// filters and masks always use the user's attributes: the agent sees what the user sees.
	a := s.decideOne(agent, r, columns, user)
	u := s.decideOne(user, r, columns, user)
	d := Decision{Allow: a.Allow && u.Allow}
	d.Policies = union(a.Policies, u.Policies)
	d.Matched = union(a.Matched, u.Matched)
	switch {
	case !a.Allow:
		d.Reason = "agent " + agent.ID + ": " + a.Reason
	case !u.Allow:
		d.Reason = "user " + user.ID + ": " + u.Reason
	}
	if d.Allow {
		d.RowFilters = union(a.RowFilters, u.RowFilters)
		for _, m := range []map[string]string{a.Masks, u.Masks} {
			for k, v := range m {
				if d.Masks == nil {
					d.Masks = map[string]string{}
				}
				if _, ok := d.Masks[k]; !ok {
					d.Masks[k] = v
				}
			}
		}
	}
	return d
}

func (s *Set) decideOne(p model.Principal, r model.Resource, columns []string, ctx model.Principal) Decision {
	d := Decision{Allow: true}
	cols := columns
	if len(cols) == 0 {
		for _, c := range r.Columns {
			cols = append(cols, c.Name)
		}
	}
	deny := func(pol Policy, reason string) {
		d.Allow = false
		if d.Reason == "" {
			d.Reason = reason
		}
	}
	for _, pol := range s.policies {
		if !s.matchesResource(pol.Match, r) || exempt(pol.Unless, p) {
			continue
		}
		switch pol.Effect {
		case EffectDeny:
			d.Policies = append(d.Policies, pol.ID)
			d.Matched = append(d.Matched, pol.ID+": "+describe(pol.Match, r, ""))
			deny(pol, "denied by policy "+pol.ID)
		case EffectRowFilter:
			d.Policies = append(d.Policies, pol.ID)
			d.Matched = append(d.Matched, pol.ID+": "+describe(pol.Match, r, ""))
			expr, err := render(pol.RowFilter, ctx, "")
			if err != nil {
				deny(pol, "policy "+pol.ID+": "+err.Error())
				continue
			}
			d.RowFilters = append(d.RowFilters, expr)
		case EffectMask:
			for _, name := range cols {
				col, ok := r.Column(name)
				if !ok || !tagsMatch(pol.Match.ColumnTags, col.Tags) {
					continue
				}
				if _, done := d.Masks[col.Name]; done {
					continue // the first matching mask policy wins; a column takes one mask
				}
				d.Policies = append(d.Policies, pol.ID)
				d.Matched = append(d.Matched, pol.ID+": "+describe(pol.Match, r, col.Name))
				expr, err := render(pol.Mask, ctx, col.Name)
				if err != nil {
					deny(pol, "policy "+pol.ID+": "+err.Error())
					continue
				}
				if d.Masks == nil {
					d.Masks = map[string]string{}
				}
				d.Masks[col.Name] = expr
			}
		}
	}
	if !d.Allow {
		d.RowFilters, d.Masks = nil, nil
	}
	d.Policies = union(d.Policies, nil)
	d.Matched = union(d.Matched, nil)
	return d
}

// describe names the attributes of r (and of one column) that made a policy match.
func describe(m Match, r model.Resource, column string) string {
	var parts []string
	if len(m.DataClasses) > 0 || m.MinDataClass != "" {
		parts = append(parts, "data_class="+r.DataClass)
	}
	for _, k := range sortedKeys(m.Tags) {
		parts = append(parts, "tag "+k+"="+r.Tags[k])
	}
	if len(m.Types) > 0 {
		parts = append(parts, "type="+r.Type)
	}
	if len(m.Names) > 0 {
		parts = append(parts, "name="+r.Name)
	}
	if column != "" {
		col, _ := r.Column(column)
		for _, k := range sortedKeys(m.ColumnTags) {
			parts = append(parts, "column "+col.Name+" tag "+k+"="+col.Tags[k])
		}
	}
	if len(parts) == 0 {
		return "every object"
	}
	return strings.Join(parts, ", ")
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Protected reports whether any policy could change what some principal sees of r:
// a denial, a row filter or a column mask. The credential guard cannot tell who is
// asking for storage credentials, so such objects must never be read through vended
// file credentials. A mask policy also protects objects whose columns are not known
// yet, because a tagged column could be among them.
func (s *Set) Protected(r model.Resource) (bool, string) {
	for _, pol := range s.policies {
		if !s.matchesResource(pol.Match, r) {
			continue
		}
		switch pol.Effect {
		case EffectDeny:
			return true, "access policy " + pol.ID
		case EffectRowFilter:
			return true, "row filter " + pol.ID
		case EffectMask:
			if len(r.Columns) == 0 {
				return true, "column mask " + pol.ID + " (columns of the object are not known)"
			}
			for _, c := range r.Columns {
				if tagsMatch(pol.Match.ColumnTags, c.Tags) {
					return true, "column mask " + pol.ID
				}
			}
		}
	}
	return false, ""
}

func (s *Set) matchesResource(m Match, r model.Resource) bool {
	if len(m.DataClasses) > 0 && !contains(m.DataClasses, r.DataClass) {
		return false
	}
	if m.MinDataClass != "" {
		rank := s.ladder.Rank(r.DataClass)
		if rank < 0 || rank < s.ladder.Rank(m.MinDataClass) {
			return false
		}
	}
	if !tagsMatch(m.Tags, r.Tags) {
		return false
	}
	if len(m.Types) > 0 && !contains(m.Types, r.Type) {
		return false
	}
	if len(m.Names) > 0 {
		ok := false
		for _, g := range m.Names {
			if hit, _ := path.Match(g, r.Name); hit {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func exempt(u Unless, p model.Principal) bool {
	for _, g := range u.GroupsAny {
		if p.InGroup(g) {
			return true
		}
	}
	for _, ref := range u.Principals {
		if p.Matches(ref) {
			return true
		}
	}
	for _, k := range u.Kinds {
		if p.Kind == k {
			return true
		}
	}
	if len(u.Attributes) > 0 && tagsMatch(u.Attributes, p.Attributes) {
		return true
	}
	return false
}

func tagsMatch(want, have map[string]string) bool {
	for k, v := range want {
		if have[k] != v {
			return false
		}
	}
	return true
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func union(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, xs := range [][]string{a, b} {
		for _, x := range xs {
			if !seen[x] {
				seen[x] = true
				out = append(out, x)
			}
		}
	}
	return out
}

// render substitutes ${principal.id} and ${principal.attr.KEY} with quoted SQL string
// literals and ${column} with a quoted identifier, in one pass, so a substituted value is
// never scanned for placeholders again. A missing attribute is an error, so the caller
// fails closed.
func render(tmpl string, p model.Principal, column string) (string, error) {
	var err error
	out := placeholder.ReplaceAllStringFunc(tmpl, func(m string) string {
		key := m[2 : len(m)-1]
		var v string
		var ok bool
		switch {
		case key == "column" && column != "":
			return quoteIdent(column)
		case key == "principal.id":
			v, ok = p.ID, p.ID != ""
		case strings.HasPrefix(key, "principal.attr."):
			v, ok = p.Attributes[strings.TrimPrefix(key, "principal.attr.")]
		}
		if !ok {
			if err == nil {
				err = fmt.Errorf("missing %s for %s", key, p.ID)
			}
			return m
		}
		return quoteLiteral(v)
	})
	return out, err
}

func quoteLiteral(v string) string { return "'" + strings.ReplaceAll(v, "'", "''") + "'" }

func quoteIdent(v string) string { return `"` + strings.ReplaceAll(v, `"`, `""`) + `"` }

// Store holds the active policy set and swaps it atomically.
type Store struct {
	cur    atomic.Pointer[Set]
	ladder model.Ladder
}

// NewStore returns a store with an empty policy set (everything allowed by policy; grants still apply).
func NewStore(ladder model.Ladder) *Store {
	s := &Store{ladder: ladder}
	s.cur.Store(&Set{ladder: ladder, version: "empty"})
	return s
}

// Current returns the active set.
func (s *Store) Current() *Set { return s.cur.Load() }

// Apply validates src and, only if valid and all tests pass, makes it the active set.
func (s *Store) Apply(src []byte) (*Set, error) {
	return s.ApplyIf(src, nil)
}

// ApplyIf is Apply with a last check: after src has passed validation and its tests,
// commit is called with the new set, and the set becomes active only if commit returns
// nil. It lets the caller put the change on record before it takes effect.
func (s *Store) ApplyIf(src []byte, commit func(*Set) error) (*Set, error) {
	set, err := Parse(src, s.ladder)
	if err != nil {
		return nil, err
	}
	if commit != nil {
		if err := commit(set); err != nil {
			return nil, err
		}
	}
	s.cur.Store(set)
	return set, nil
}
