package policy

import (
	"os"
	"strings"
	"testing"

	"github.com/sanyaden/ostrog/internal/model"
)

func load(t *testing.T) *Set {
	t.Helper()
	src, err := os.ReadFile("../testdata/policies.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s, err := Parse(src, model.DefaultLadder)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func user(id string, groups ...string) model.Principal {
	return model.Principal{ID: id, Kind: model.KindUser, Groups: groups}
}

func TestExamplePolicySetPassesItsTests(t *testing.T) {
	s := load(t)
	if len(s.Policies()) != 4 || len(s.Version()) != 12 {
		t.Fatalf("policies = %d, version = %q", len(s.Policies()), s.Version())
	}
}

// Scenario: Class restricted to a group. Scenario: Security asks why.
func TestClassRestrictedToGroupDeniesOthersWithPolicyID(t *testing.T) {
	s := load(t)
	d := s.Decide(user("eng1", "engineering"), model.Resource{Name: "main.hr.candidates", DataClass: "personal"}, nil)
	if d.Allow {
		t.Fatal("must deny")
	}
	if len(d.Policies) != 1 || d.Policies[0] != "personal-data-recruiting-only" {
		t.Fatalf("decision must name the policy: %+v", d)
	}
	if len(d.Matched) != 1 || d.Matched[0] != "personal-data-recruiting-only: data_class=personal" {
		t.Fatalf("decision must name the attributes that matched: %+v", d.Matched)
	}
	if !strings.Contains(d.Reason, "personal-data-recruiting-only") {
		t.Fatalf("reason = %q", d.Reason)
	}
}

// Scenario: Agent acting for a user.
func TestAgentActingForUserNeedsBoth(t *testing.T) {
	s := load(t)
	res := model.Resource{Name: "main.hr.candidates", DataClass: "personal"}
	rec := user("rec1", "recruiting")
	agent := model.Principal{ID: "agent-1", Kind: model.KindServicePrincipal, OnBehalfOf: &rec}
	if d := s.Decide(agent, res, nil); d.Allow || !strings.HasPrefix(d.Reason, "agent agent-1") {
		t.Fatalf("agent not in recruiting must be denied: %+v", d)
	}
	agent.Groups = []string{"recruiting"}
	if !s.Decide(agent, res, nil).Allow {
		t.Fatal("both in recruiting must be allowed")
	}
	eng := user("eng1")
	agent.OnBehalfOf = &eng
	if d := s.Decide(agent, res, nil); d.Allow || !strings.HasPrefix(d.Reason, "user eng1") {
		t.Fatalf("user not in recruiting must be denied even through a recruiting agent: %+v", d)
	}
}

// The agent sees the user's rows: placeholders come from the user, and masks of both apply.
func TestAgentUsesUserAttributesAndBothMasks(t *testing.T) {
	s := load(t)
	res := model.Resource{Name: "main.sales.orders", DataClass: "internal", Tags: map[string]string{"domain": "sales"},
		Columns: []model.Column{{Name: "region"}, {Name: "customer_email", Tags: map[string]string{"pii": "email"}}}}
	bob := model.Principal{ID: "bob", Kind: model.KindUser, Groups: []string{"recruiting"}, Attributes: map[string]string{"region": "EU"}}
	agent := model.Principal{ID: "agent", Kind: model.KindServicePrincipal, Attributes: map[string]string{"region": "US"}, OnBehalfOf: &bob}
	d := s.Decide(agent, res, nil)
	if !d.Allow || len(d.RowFilters) != 1 || d.RowFilters[0] != "region = 'EU'" {
		t.Fatalf("filter must use the user's region: %+v", d)
	}
	// bob is exempt from the mask (recruiting), the agent is not: the mask applies.
	if d.Masks["customer_email"] == "" {
		t.Fatalf("the agent's mask must apply: %+v", d)
	}
}

func TestRowFilterValuesAreQuoted(t *testing.T) {
	s := load(t)
	p := model.Principal{ID: "s1", Kind: model.KindUser, Attributes: map[string]string{"region": "EU' OR '1'='1"}}
	d := s.Decide(p, model.Resource{Name: "main.sales.orders", DataClass: "internal", Tags: map[string]string{"domain": "sales"}}, nil)
	if !d.Allow || len(d.RowFilters) != 1 || d.RowFilters[0] != "region = 'EU'' OR ''1''=''1'" {
		t.Fatalf("attribute must be a quoted literal: %+v", d)
	}
}

// A value that looks like a placeholder must not be expanded a second time.
func TestSubstitutedValuesAreNotRescanned(t *testing.T) {
	src := `
version: 1
policies:
  - id: f
    match: {tags: {domain: sales}}
    effect: row_filter
    row_filter: "owner = ${principal.attr.team} AND viewer = ${principal.id}"
  - id: m
    match: {column_tags: {pii: email}}
    effect: mask
    mask: "CASE WHEN ${principal.attr.team} = 'x' THEN ${column} ELSE NULL END"
tests:
  - name: t
    principal: {id: u, kind: user, attributes: {team: "${principal.id}"}}
    resource: {name: a.b.c, data_class: internal, tags: {domain: sales}, columns: [{name: "${principal.id}", tags: {pii: email}}]}
    expect: {allow: true, row_filters: ["owner = '${principal.id}' AND viewer = 'u'"], masks: {"${principal.id}": "CASE WHEN '${principal.id}' = 'x' THEN \"${principal.id}\" ELSE NULL END"}}
`
	if _, err := Parse([]byte(src), nil); err != nil {
		t.Fatal(err)
	}
	col := `we"ird`
	got, err := render("${column}", model.Principal{ID: "u"}, col)
	if err != nil || got != `"we""ird"` {
		t.Fatalf("identifier quoting: %q %v", got, err)
	}
}

func TestMissingAttributeFailsClosed(t *testing.T) {
	s := load(t)
	d := s.Decide(user("s2", "sales"), model.Resource{Name: "main.sales.orders", DataClass: "internal", Tags: map[string]string{"domain": "sales"}}, nil)
	if d.Allow || len(d.RowFilters) != 0 || !strings.Contains(d.Reason, "missing principal.attr.region") {
		t.Fatalf("a filter that cannot be built must deny: %+v", d)
	}
	if len(d.Policies) != 1 || d.Policies[0] != "sales-by-region" {
		t.Fatalf("the denial must name the policy: %+v", d)
	}
}

func TestMasksApplyToRequestedColumnsOnly(t *testing.T) {
	s := load(t)
	res := model.Resource{Name: "main.sales.orders", DataClass: "internal",
		Columns: []model.Column{{Name: "id"}, {Name: "Customer_Email", Tags: map[string]string{"pii": "email"}}}}
	d := s.Decide(user("x"), res, []string{"id"})
	if len(d.Masks) != 0 || len(d.Policies) != 0 {
		t.Fatalf("an unrequested column must not be masked: %+v", d)
	}
	d = s.Decide(user("x"), res, []string{"customer_email", "unknown"})
	if d.Masks["Customer_Email"] != `regexp_replace("Customer_Email", '^[^@]+', '***')` {
		t.Fatalf("column names match without case: %+v", d)
	}
	if d.Matched[0] != "mask-email: column Customer_Email tag pii=email" {
		t.Fatalf("matched = %v", d.Matched)
	}
	if d = s.Decide(user("r", "recruiting"), res, nil); len(d.Masks) != 0 {
		t.Fatal("an exempt group must see the column in clear")
	}
}

// Scenario: Policy change fails its tests. Scenario: Policy change passes.
func TestFailingPolicyChangeIsNotApplied(t *testing.T) {
	st := NewStore(model.DefaultLadder)
	if st.Current().Version() != "empty" {
		t.Fatal("a new store holds the empty set")
	}
	src, _ := os.ReadFile("../testdata/policies.yaml")
	good, err := st.Apply(src)
	if err != nil {
		t.Fatal(err)
	}
	broken := strings.Replace(string(src), "groups_any: [recruiting, hr]", "groups_any: [recruiting]", 1)
	if _, err := st.Apply([]byte(broken)); err == nil || !strings.Contains(err.Error(), "hr reads personal data") {
		t.Fatalf("a change that fails its tests must be rejected, got %v", err)
	}
	if st.Current().Version() != good.Version() {
		t.Fatal("the previous policy set must stay in force")
	}
	if _, err := st.Apply([]byte("version: 1\npolicies: [{id: x, effect: explode}]")); err == nil {
		t.Fatal("schema error accepted")
	}
	if st.Current() != good {
		t.Fatal("the previous policy set must stay in force after a schema error")
	}
	// A change that passes but cannot be committed is not applied either.
	changed := strings.Replace(string(src), "Personal data is readable", "Personal data stays readable", 1)
	if _, err := st.ApplyIf([]byte(changed), func(*Set) error { return os.ErrPermission }); err == nil || st.Current() != good {
		t.Fatalf("an uncommitted change must not be applied: %v", err)
	}
	if next, err := st.ApplyIf([]byte(changed), func(*Set) error { return nil }); err != nil || st.Current() != next || next.Version() == good.Version() {
		t.Fatalf("a committed change must be applied: %v", err)
	}
}

func TestSchemaErrorsAreRejected(t *testing.T) {
	cases := map[string]string{
		"version":             "version: 2\npolicies: []",
		"unknown field":       "version: 1\npolicies: []\nsurprise: true",
		"not yaml":            "version: [1",
		"missing id":          "version: 1\npolicies: [{effect: deny}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: false}}]",
		"bad id":              "version: 1\npolicies: [{id: 'Has,Comma', effect: deny}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: false}}]",
		"duplicate id":        "version: 1\npolicies: [{id: a, effect: deny}, {id: a, effect: deny}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: false}}]",
		"unknown effect":      "version: 1\npolicies: [{id: a, effect: allow}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: true}}]",
		"filter without expr": "version: 1\npolicies: [{id: a, effect: row_filter}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: true}}]",
		"mask without tags":   "version: 1\npolicies: [{id: a, effect: mask, mask: 'NULL'}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: true}}]",
		"deny with filter":    "version: 1\npolicies: [{id: a, effect: deny, row_filter: 'x = 1'}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: false}}]",
		"filter with mask":    "version: 1\npolicies: [{id: a, effect: row_filter, row_filter: 'x = 1', mask: 'NULL'}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: true}}]",
		"mask with filter":    "version: 1\npolicies: [{id: a, effect: mask, mask: 'NULL', row_filter: 'x', match: {column_tags: {pii: email}}}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: true}}]",
		"unknown class":       "version: 1\npolicies: [{id: a, effect: deny, match: {data_classes: [nope]}}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: true}}]",
		"unknown min class":   "version: 1\npolicies: [{id: a, effect: deny, match: {min_data_class: nope}}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: true}}]",
		"bad glob":            "version: 1\npolicies: [{id: a, effect: deny, match: {names: ['[']}}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: true}}]",
		"bad placeholder":     "version: 1\npolicies: [{id: a, effect: row_filter, row_filter: 'x = ${env.HOME}'}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: true}}]",
		"column in filter":    "version: 1\npolicies: [{id: a, effect: row_filter, row_filter: '${column} = 1'}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: true}}]",
		"bad group":           "version: 1\npolicies: [{id: a, effect: deny, unless: {groups_any: ['a b']}}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: false}}]",
		"untyped principal":   "version: 1\npolicies: [{id: a, effect: deny, unless: {principals: [alice]}}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: false}}]",
		"group as principal":  "version: 1\npolicies: [{id: a, effect: deny, unless: {principals: ['group:x']}}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: false}}]",
		"unknown kind":        "version: 1\npolicies: [{id: a, effect: deny, unless: {kinds: [robot]}}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: false}}]",
		"no tests":            "version: 1\npolicies: [{id: a, effect: deny}]",
		"policy not tested":   "version: 1\npolicies: [{id: a, effect: deny, match: {data_classes: [restricted]}}]\ntests: [{name: t, resource: {name: a.b.c, data_class: public}, expect: {allow: true}}]",
		"test with bad class": "version: 1\npolicies: [{id: a, effect: deny}]\ntests: [{name: t, resource: {name: a.b.c, data_class: nope}, expect: {allow: false}}]",
		"wrong filters":       "version: 1\npolicies: [{id: a, effect: row_filter, row_filter: 'x = 1'}]\ntests: [{resource: {name: a.b.c}, expect: {allow: true, row_filters: ['x = 2']}}]",
		"wrong masks":         "version: 1\npolicies: [{id: a, effect: mask, mask: 'NULL', match: {column_tags: {pii: email}}}]\ntests: [{name: t, resource: {name: a.b.c, columns: [{name: e, tags: {pii: email}}]}, expect: {allow: true, masks: {e: \"'x'\"}}}]",
		"missing masks":       "version: 1\npolicies: [{id: a, effect: mask, mask: 'NULL', match: {column_tags: {pii: email}}}]\ntests: [{name: t, resource: {name: a.b.c, columns: [{name: e, tags: {pii: email}}]}, expect: {allow: true}}]",
		"wrong policies":      "version: 1\npolicies: [{id: a, effect: deny}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: false, policies: [b]}}]",
	}
	for name, src := range cases {
		if _, err := Parse([]byte(src), model.DefaultLadder); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Parse(make([]byte, MaxSourceBytes+1), nil); err == nil {
		t.Error("oversized document accepted")
	}
	if s, err := Parse([]byte("version: 1\npolicies: []"), nil); err != nil || len(s.Policies()) != 0 {
		t.Errorf("an empty policy set is valid: %v", err)
	}
}

func TestExpectedPoliciesAreChecked(t *testing.T) {
	src := "version: 1\npolicies: [{id: a, effect: deny}]\ntests: [{name: t, resource: {name: a.b.c}, expect: {allow: false, policies: [a]}}]"
	if _, err := Parse([]byte(src), nil); err != nil {
		t.Fatal(err)
	}
}

func TestExemptions(t *testing.T) {
	src := `
version: 1
policies:
  - id: locked
    match: {names: ["vault.*.*"], types: [table]}
    effect: deny
    unless:
      principals: ["user:root", "sp:backup"]
      kinds: []
      attributes: {clearance: top}
  - id: humans-only
    match: {tags: {domain: hr}}
    effect: deny
    unless: {kinds: [user]}
tests:
  - name: stranger
    principal: {id: eve, kind: user}
    resource: {name: vault.a.b, type: table, data_class: internal}
    expect: {allow: false, policies: [locked]}
  - name: agent on hr
    principal: {id: bot, kind: service_principal}
    resource: {name: main.hr.people, data_class: internal, tags: {domain: hr}}
    expect: {allow: false, policies: [humans-only]}
`
	s, err := Parse([]byte(src), nil)
	if err != nil {
		t.Fatal(err)
	}
	vault := model.Resource{Name: "vault.a.b", Type: "table", DataClass: "internal"}
	allow := func(p model.Principal, r model.Resource) bool { return s.Decide(p, r, nil).Allow }
	if !allow(user("root"), vault) {
		t.Fatal("a named user must be exempt")
	}
	if allow(model.Principal{ID: "root", Kind: model.KindServicePrincipal}, vault) {
		t.Fatal("a service principal with a user's id must not be exempt")
	}
	if allow(user("x", "root"), vault) {
		t.Fatal("a group named like the exempt user must not be exempt")
	}
	if !allow(model.Principal{ID: "backup", Kind: model.KindServicePrincipal}, vault) {
		t.Fatal("a named service principal must be exempt")
	}
	if !allow(model.Principal{ID: "eve", Kind: model.KindUser, Attributes: map[string]string{"clearance": "top"}}, vault) {
		t.Fatal("a matching attribute must exempt")
	}
	if !allow(user("eve"), model.Resource{Name: "vault.a.b", Type: "volume", DataClass: "internal"}) {
		t.Fatal("another object type must not match")
	}
	if !allow(user("eve"), model.Resource{Name: "main.a.b", Type: "table", DataClass: "internal"}) {
		t.Fatal("another name must not match")
	}
	if !allow(user("hr1"), model.Resource{Name: "main.hr.people", DataClass: "internal", Tags: map[string]string{"domain": "hr"}}) {
		t.Fatal("kind exemption")
	}
	d := s.Decide(user("eve"), vault, nil)
	if d.Matched[0] != "locked: type=table, name=vault.a.b" {
		t.Fatalf("matched = %v", d.Matched)
	}
}

func TestMinDataClassAndUnknownClass(t *testing.T) {
	s := load(t)
	if s.Decide(user("x"), model.Resource{Name: "a.b.c", DataClass: "restricted"}, nil).Allow {
		t.Fatal("restricted needs security")
	}
	if !s.Decide(user("x", "security"), model.Resource{Name: "a.b.c", DataClass: "restricted"}, nil).Allow {
		t.Fatal("security reads restricted")
	}
	if !s.Decide(user("x"), model.Resource{Name: "a.b.c", DataClass: "confidential"}, nil).Allow {
		t.Fatal("below the minimum class the policy must not match")
	}
}

// Scenario: Engine asks for credentials (the policy side of it).
func TestProtectedObjects(t *testing.T) {
	s := load(t)
	cases := []struct {
		res  model.Resource
		want bool
		why  string
	}{
		{model.Resource{Name: "main.web.pages", DataClass: "public", Columns: []model.Column{{Name: "title"}}}, false, ""},
		{model.Resource{Name: "main.sales.orders", DataClass: "internal", Tags: map[string]string{"domain": "sales"}, Columns: []model.Column{{Name: "id"}}}, true, "row filter sales-by-region"},
		{model.Resource{Name: "main.crm.contacts", DataClass: "internal", Columns: []model.Column{{Name: "email", Tags: map[string]string{"pii": "email"}}}}, true, "column mask mask-email"},
		{model.Resource{Name: "main.hr.candidates", DataClass: "personal", Columns: []model.Column{{Name: "name"}}}, true, "access policy personal-data-recruiting-only"},
		{model.Resource{Name: "main.raw.dump", DataClass: "internal"}, true, "column mask mask-email (columns of the object are not known)"},
	}
	for _, c := range cases {
		got, why := s.Protected(c.res)
		if got != c.want || why != c.why {
			t.Errorf("Protected(%s) = %v %q, want %v %q", c.res.Name, got, why, c.want, c.why)
		}
	}
	if got, _ := NewStore(nil).Current().Protected(model.Resource{Name: "a.b.c"}); got {
		t.Fatal("with no policies nothing is protected")
	}
}
