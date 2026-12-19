package policy

import (
	"os"
	"strings"
	"testing"

	"github.com/sanyaden/ostrog/internal/model"
)

func load(t *testing.T) *Set {
	t.Helper()
	src, err := os.ReadFile("../../examples/policies.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s, err := Parse(src, model.DefaultLadder)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestExamplePolicySetPassesItsTests(t *testing.T) { load(t) }

func TestClassRestrictedToGroupDeniesOthersWithPolicyID(t *testing.T) {
	s := load(t)
	d := s.Decide(model.Principal{ID: "eng1", Groups: []string{"engineering"}}, model.Resource{Name: "main.hr.candidates", DataClass: "personal"}, nil)
	if d.Allow {
		t.Fatal("must deny")
	}
	if len(d.Policies) != 1 || d.Policies[0] != "personal-data-recruiting-only" {
		t.Fatalf("decision must name the policy: %+v", d)
	}
}

func TestAgentActingForUserNeedsBoth(t *testing.T) {
	s := load(t)
	res := model.Resource{Name: "main.hr.candidates", DataClass: "personal"}
	user := model.Principal{ID: "rec1", Groups: []string{"recruiting"}}
	agent := model.Principal{ID: "agent-1", Kind: model.KindServicePrincipal, OnBehalfOf: &user}
	if s.Decide(agent, res, nil).Allow {
		t.Fatal("agent not in recruiting must be denied")
	}
	agent.Groups = []string{"recruiting"}
	eng := model.Principal{ID: "eng1"}
	agent.OnBehalfOf = &eng
	if s.Decide(agent, res, nil).Allow {
		t.Fatal("user not in recruiting must be denied even through a recruiting agent")
	}
}

func TestRowFilterValuesAreQuoted(t *testing.T) {
	s := load(t)
	p := model.Principal{ID: "s1", Attributes: map[string]string{"region": "EU' OR '1'='1"}}
	d := s.Decide(p, model.Resource{Name: "main.sales.orders", DataClass: "internal", Tags: map[string]string{"domain": "sales"}}, nil)
	if !d.Allow || len(d.RowFilters) != 1 || d.RowFilters[0] != "region = 'EU'' OR ''1''=''1'" {
		t.Fatalf("attribute must be a quoted literal: %+v", d)
	}
}

func TestFailingPolicyChangeIsNotApplied(t *testing.T) {
	store := NewStore(model.DefaultLadder)
	good, _ := os.ReadFile("../../examples/policies.yaml")
	if _, err := store.Apply(good); err != nil {
		t.Fatal(err)
	}
	before := store.Current().Version()
	bad := strings.Replace(string(good), "groups_any: [recruiting, hr]", "groups_any: [recruiting, hr, engineering]", 1)
	if _, err := store.Apply([]byte(bad)); err == nil {
		t.Fatal("change that breaks a test must be rejected")
	}
	if store.Current().Version() != before {
		t.Fatal("previous policy set must stay in force")
	}
}

func TestSchemaErrorsAreRejected(t *testing.T) {
	cases := map[string]string{
		"unknown effect":   "version: 1\npolicies:\n  - {id: a, effect: allow}\n",
		"duplicate id":     "version: 1\npolicies:\n  - {id: a, effect: deny}\n  - {id: a, effect: deny}\n",
		"unknown class":    "version: 1\npolicies:\n  - {id: a, effect: deny, match: {data_classes: [secret]}}\n",
		"mask w/o columns": "version: 1\npolicies:\n  - {id: a, effect: mask, mask: \"'x'\"}\n",
		"bad placeholder":  "version: 1\npolicies:\n  - {id: a, effect: row_filter, row_filter: \"x = ${user.name}\"}\n",
		"unknown field":    "version: 1\npolicies:\n  - {id: a, effect: deny, mtach: {}}\n",
		"wrong version":    "version: 2\npolicies: []\n",
	}
	for name, src := range cases {
		if _, err := Parse([]byte(src), model.DefaultLadder); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestProtectedObjects(t *testing.T) {
	s := load(t)
	if ok, _ := s.Protected(model.Resource{Name: "main.sales.orders", DataClass: "internal", Tags: map[string]string{"domain": "sales"}}); !ok {
		t.Fatal("row-filtered table must be protected")
	}
	if ok, _ := s.Protected(model.Resource{Name: "main.hr.c", DataClass: "personal", Columns: []model.Column{{Name: "email", Tags: map[string]string{"pii": "email"}}}}); !ok {
		t.Fatal("masked table must be protected")
	}
	if ok, _ := s.Protected(model.Resource{Name: "main.web.pages", DataClass: "public"}); ok {
		t.Fatal("plain public table must not be protected")
	}
}
