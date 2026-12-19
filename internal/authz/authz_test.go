package authz

import (
	"errors"
	"testing"

	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/policy"
	"github.com/sanyaden/ostrog/internal/tags"
)

const policies = `
version: 1
policies:
  - id: personal-hr-only
    match: {data_classes: [personal]}
    effect: deny
    unless: {groups_any: [hr]}
  - id: mask-email
    match: {column_tags: {pii: email}}
    effect: mask
    mask: "NULL"
tests:
  - name: outsider
    principal: {id: x, kind: user}
    resource: {name: main.hr.people, data_class: personal}
    expect: {allow: false}
  - name: mask
    principal: {id: x, kind: user}
    resource: {name: main.crm.contacts, data_class: internal, columns: [{name: email, tags: {pii: email}}]}
    expect: {allow: true, masks: {email: "NULL"}}
`

func setup(t *testing.T) *Authorizer {
	t.Helper()
	objs, err := tags.NewRegistry(tags.Config{Tags: []tags.TagDef{{Key: "pii", Values: []string{"email"}}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []model.Resource{
		{Name: "main.web.pages", DataClass: "public", Columns: []model.Column{{Name: "title"}}},
		{Name: "main.crm.contacts", DataClass: "internal", Columns: []model.Column{{Name: "email", Tags: map[string]string{"pii": "email"}}}},
		{Name: "main.hr.people", DataClass: "personal", Columns: []model.Column{{Name: "name"}}},
		{Name: "main.fin.ledger", DataClass: "confidential", Columns: []model.Column{{Name: "amount"}}},
	} {
		if _, err := objs.Register(r); err != nil {
			t.Fatal(err)
		}
	}
	g := grants.NewStore(nil, nil)
	if err := g.Load(grants.Seed{
		Owners: map[string]string{"main": "user:root"},
		Grants: []grants.SeedGrant{
			{Securable: "main", Grantee: "group:staff", Privileges: []grants.Privilege{grants.Select}},
			{Securable: "main.web", Grantee: "group:guests", Privileges: []grants.Privilege{grants.Browse}},
			{Securable: "main.web", Grantee: "sp:agent", Privileges: []grants.Privilege{grants.Select}},
			{Securable: "main.fin.ledger", Grantee: "user:fin", Privileges: []grants.Privilege{grants.Select, grants.Modify}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	ps := policy.NewStore(objs.Classes())
	if _, err := ps.Apply([]byte(policies)); err != nil {
		t.Fatal(err)
	}
	return &Authorizer{Grants: g, Objects: objs, Policies: ps, GatewayOnlyClass: "confidential"}
}

func user(id string, groups ...string) model.Principal {
	return model.Principal{ID: id, Kind: model.KindUser, Groups: groups}
}

func TestReadNeedsGrantAndPolicy(t *testing.T) {
	a := setup(t)
	if _, d := a.Read(user("s", "staff"), "main.web.pages", nil); !d.Allow {
		t.Fatalf("staff reads public pages: %+v", d)
	}
	if _, d := a.Read(user("g", "guests"), "main.web.pages", nil); d.Allow || d.Reason != "user:g has no SELECT on main.web.pages" {
		t.Fatalf("BROWSE is not SELECT: %+v", d)
	}
	if _, d := a.Read(user("s", "staff"), "main.hr.people", nil); d.Allow || d.Policies[0] != "personal-hr-only" {
		t.Fatalf("a grant does not override a policy: %+v", d)
	}
	if _, d := a.Read(user("h", "staff", "hr"), "main.hr.people", nil); !d.Allow {
		t.Fatalf("hr reads personal data: %+v", d)
	}
	if _, d := a.Read(user("s", "staff"), "main.crm.contacts", nil); !d.Allow || d.Masks["email"] != "NULL" {
		t.Fatalf("mask must apply: %+v", d)
	}
	if res, d := a.Read(user("root"), "main.nope.nothing", nil); d.Allow || d.Reason != "object is not registered" || res.Name != "main.nope.nothing" {
		t.Fatalf("unregistered objects are denied even for the owner: %+v", d)
	}
}

func TestAgentNeedsGrantsForBoth(t *testing.T) {
	a := setup(t)
	staff := user("s", "staff")
	agent := model.Principal{ID: "agent", Kind: model.KindServicePrincipal, OnBehalfOf: &staff}
	if _, d := a.Read(agent, "main.web.pages", nil); !d.Allow {
		t.Fatalf("both hold SELECT: %+v", d)
	}
	if _, d := a.Read(agent, "main.crm.contacts", nil); d.Allow || d.Reason != "sp:agent has no SELECT on main.crm.contacts" {
		t.Fatalf("the agent's own grant is required: %+v", d)
	}
	guest := user("g", "guests")
	agent.OnBehalfOf = &guest
	if _, d := a.Read(agent, "main.web.pages", nil); d.Allow || d.Reason != "user:g has no SELECT on main.web.pages" {
		t.Fatalf("the user's grant is required: %+v", d)
	}
	if _, ok := a.Browse(agent, "main.web.pages"); !ok {
		t.Fatal("both may browse")
	}
	if _, ok := a.Browse(agent, "main.crm.contacts"); ok {
		t.Fatal("the agent may not browse contacts")
	}
}

func TestBrowse(t *testing.T) {
	a := setup(t)
	if res, ok := a.Browse(user("g", "guests"), "main.web.pages"); !ok || res.Name != "main.web.pages" {
		t.Fatal("guests browse web")
	}
	if res, ok := a.Browse(user("g", "guests"), "main.hr.people"); ok || res.Name != "" {
		t.Fatal("a refused browse must return nothing about the object")
	}
	if _, ok := a.Browse(user("root"), "main.nope.nothing"); ok {
		t.Fatal("unregistered objects cannot be browsed")
	}
	if !a.BrowseSchema(user("g", "guests"), "main.web") || a.BrowseSchema(user("g", "guests"), "main.hr") {
		t.Fatal("BrowseSchema by schema grant")
	}
	if !a.BrowseSchema(user("fin"), "main.fin") || a.BrowseSchema(user("fin"), "main.crm") {
		t.Fatal("BrowseSchema by a grant on one object in the schema")
	}
}

func TestGatewayOnly(t *testing.T) {
	a := setup(t)
	for name, want := range map[string]string{
		"main.web.pages":    "",
		"main.crm.contacts": "column mask mask-email applies; read through the gateway",
		"main.hr.people":    "data class personal is readable only through the gateway",
		"main.fin.ledger":   "data class confidential is readable only through the gateway",
		"main.x.unknown":    "object is not registered with ostrog",
	} {
		ok, why := a.MayVendCredentials(name)
		if ok != (want == "") || why != want {
			t.Errorf("MayVendCredentials(%s) = %v %q, want reason %q", name, ok, why, want)
		}
	}
	a.GatewayOnlyClass = ""
	if ok, why := a.MayVendCredentials("main.hr.people"); ok || why != "access policy personal-hr-only applies; read through the gateway" {
		t.Fatalf("an object under a deny policy must stay gateway-only: %v %q", ok, why)
	}
	if ok, _ := a.MayVendCredentials("main.fin.ledger"); !ok {
		t.Fatal("with no class limit and no policy, credentials may be vended")
	}
}

func TestSetClassNeedsModify(t *testing.T) {
	a := setup(t)
	if _, err := a.SetClass(user("s", "staff"), "main.fin.ledger", "restricted"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("SELECT is not enough to change a class, got %v", err)
	}
	if _, err := a.SetClass(user("fin"), "main.x.unknown", "restricted"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unknown object, got %v", err)
	}
	rv, err := a.SetClass(user("fin"), "main.fin.ledger", "restricted")
	if err != nil || rv != nil {
		t.Fatalf("MODIFY raises at once: %v %v", rv, err)
	}
	rv, err = a.SetClass(user("fin"), "main.fin.ledger", "public")
	if err != nil || rv == nil {
		t.Fatalf("lowering opens a review: %v %v", rv, err)
	}
	if rv, err := a.SetClass(user("root"), "main.fin.ledger", "personal"); err != nil || rv == nil {
		t.Fatalf("the owner may ask too: %v %v", rv, err)
	}
	fin := user("fin")
	agent := model.Principal{ID: "agent", Kind: model.KindServicePrincipal, OnBehalfOf: &fin}
	if _, err := a.SetClass(agent, "main.fin.ledger", "restricted"); !errors.Is(err, ErrForbidden) {
		t.Fatal("an agent must not change classes")
	}
}
