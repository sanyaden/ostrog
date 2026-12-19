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
	Principals []string          `yaml:"principals,omitempty" json:"principals,omitempty"`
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
	Policies   []string          `json:"policies,omitempty"`
	Reason     string            `json:"reason,omitempty"`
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

var placeholder = regexp.MustCompile(`\$\{([^}]*)\}`)
var validPlaceholder = regexp.MustCompile(`^principal\.(id|attr\.[A-Za-z0-9_\-]+)$`)

// Parse validates a policy document and runs its tests. It returns a usable Set
// only if the schema is valid and every test passes.
func Parse(src []byte, ladder model.Ladder) (*Set, error) {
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
		if p.ID == "" {
			errs = append(errs, fmt.Errorf("%s: id is required", where))
		} else if seen[p.ID] {
			errs = append(errs, fmt.Errorf("%s: duplicate id", where))
		}
		seen[p.ID] = true
		switch p.Effect {
		case EffectDeny:
		case EffectRowFilter:
			if strings.TrimSpace(p.RowFilter) == "" {
				errs = append(errs, fmt.Errorf("%s: row_filter is required", where))
			}
		case EffectMask:
			if strings.TrimSpace(p.Mask) == "" || len(p.Match.ColumnTags) == 0 {
				errs = append(errs, fmt.Errorf("%s: mask and match.column_tags are required", where))
			}
		default:
			errs = append(errs, fmt.Errorf("%s: unknown effect %q", where, p.Effect))
		}
		for _, c := range p.Match.DataClasses {
			if err := ladder.Check(c); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", where, err))
			}
		}
		if p.Match.MinDataClass != "" {
			if err := ladder.Check(p.Match.MinDataClass); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", where, err))
			}
		}
		for _, g := range p.Match.Names {
			if _, err := path.Match(g, ""); err != nil {
				errs = append(errs, fmt.Errorf("%s: bad name pattern %q", where, g))
			}
		}
		for _, m := range placeholder.FindAllStringSubmatch(p.RowFilter+p.Mask, -1) {
			if !validPlaceholder.MatchString(m[1]) && !(m[1] == "column" && p.Effect == EffectMask) {
				errs = append(errs, fmt.Errorf("%s: unknown placeholder ${%s}", where, m[1]))
			}
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	sum := sha256.Sum256(src)
	s := &Set{policies: f.Policies, ladder: ladder, version: hex.EncodeToString(sum[:])[:12]}
	for _, tc := range f.Tests {
		got := s.Decide(tc.Principal, tc.Resource, tc.Columns)
		if msg := compare(got, tc.Expect); msg != "" {
			errs = append(errs, fmt.Errorf("test %q: %s", tc.Name, msg))
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return s, nil
}

func compare(got Decision, want Expect) string {
	if got.Allow != want.Allow {
		return fmt.Sprintf("allow = %v, want %v (%s)", got.Allow, want.Allow, got.Reason)
	}
	if !want.Allow {
		return ""
	}
	gf, wf := append([]string(nil), got.RowFilters...), append([]string(nil), want.RowFilters...)
	sort.Strings(gf)
	sort.Strings(wf)
	if strings.Join(gf, "\x00") != strings.Join(wf, "\x00") {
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

// Decide evaluates the set for principal p reading columns of r. Empty columns means all.
// An agent acting for a user is allowed only if both are allowed; filters and masks of both apply.
func (s *Set) Decide(p model.Principal, r model.Resource, columns []string) Decision {
	if p.OnBehalfOf == nil {
		return s.decideOne(p, r, columns, p)
	}
	agent := p
	agent.OnBehalfOf = nil
	// Exemptions are checked against each principal's own groups, but placeholders in
	// filters and masks always use the user's attributes: the agent sees what the user sees.
	a := s.decideOne(agent, r, columns, *p.OnBehalfOf)
	u := s.decideOne(*p.OnBehalfOf, r, columns, *p.OnBehalfOf)
	d := Decision{Allow: a.Allow && u.Allow}
	d.Policies = union(a.Policies, u.Policies)
	switch {
	case !a.Allow:
		d.Reason = "agent " + agent.ID + ": " + a.Reason
	case !u.Allow:
		d.Reason = "user " + p.OnBehalfOf.ID + ": " + u.Reason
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
	for _, pol := range s.policies {
		if !s.matchesResource(pol.Match, r) || exempt(pol.Unless, p) {
			continue
		}
		switch pol.Effect {
		case EffectDeny:
			d.Allow = false
			d.Policies = append(d.Policies, pol.ID)
			if d.Reason == "" {
				d.Reason = "denied by policy " + pol.ID
			}
		case EffectRowFilter:
			expr, err := render(pol.RowFilter, ctx)
			d.Policies = append(d.Policies, pol.ID)
			if err != nil {
				d.Allow = false
				if d.Reason == "" {
					d.Reason = "policy " + pol.ID + ": " + err.Error()
				}
				continue
			}
			d.RowFilters = append(d.RowFilters, expr)
		case EffectMask:
			for _, name := range cols {
				col, ok := r.Column(name)
				if !ok || !tagsMatch(pol.Match.ColumnTags, col.Tags) {
					continue
				}
				expr, err := render(strings.ReplaceAll(pol.Mask, "${column}", quoteIdent(col.Name)), ctx)
				if err != nil {
					d.Allow = false
					if d.Reason == "" {
						d.Reason = "policy " + pol.ID + ": " + err.Error()
					}
					continue
				}
				if d.Masks == nil {
					d.Masks = map[string]string{}
				}
				if _, done := d.Masks[col.Name]; !done {
					d.Masks[col.Name] = expr
					d.Policies = append(d.Policies, pol.ID)
				}
			}
		}
	}
	if !d.Allow {
		d.RowFilters, d.Masks = nil, nil
	}
	d.Policies = union(d.Policies, nil)
	return d
}

// Protected reports whether any row filter or mask could apply to r for some principal.
// Such objects must never be read through vended file credentials.
func (s *Set) Protected(r model.Resource) (bool, string) {
	for _, pol := range s.policies {
		if !s.matchesResource(pol.Match, r) {
			continue
		}
		switch pol.Effect {
		case EffectRowFilter:
			return true, "row filter " + pol.ID
		case EffectMask:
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
	if contains(u.Principals, p.ID) {
		return true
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

// render substitutes ${principal.id} and ${principal.attr.KEY} with quoted SQL string literals.
// A missing attribute is an error, so the caller fails closed.
func render(tmpl string, p model.Principal) (string, error) {
	var err error
	out := placeholder.ReplaceAllStringFunc(tmpl, func(m string) string {
		key := m[2 : len(m)-1]
		var v string
		var ok bool
		switch {
		case key == "principal.id":
			v, ok = p.ID, p.ID != ""
		case strings.HasPrefix(key, "principal.attr."):
			v, ok = p.Attributes[strings.TrimPrefix(key, "principal.attr.")]
		}
		if !ok {
			err = fmt.Errorf("missing %s for %s", key, p.ID)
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
	set, err := Parse(src, s.ladder)
	if err != nil {
		return nil, err
	}
	s.cur.Store(set)
	return set, nil
}
