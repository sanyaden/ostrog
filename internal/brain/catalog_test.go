package brain

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/policy"
	"github.com/sanyaden/ostrog/internal/tags"
)

// catalogService registers ten objects that carry the tag domain=sales: four in
// shop.open, which staff may browse, and six in shop.closed, which they may not. Two
// more open objects carry no tag.
func catalogService(t *testing.T) (*Service, *audit.Log) {
	t.Helper()
	reg, err := tags.NewRegistry(tags.Config{Tags: []tags.TagDef{{Key: "domain", Values: []string{"sales", "web"}}, {Key: "tier", Values: []string{"gold"}}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	add := func(r model.Resource) {
		if _, err := reg.Register(r); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 4; i++ {
		r := model.Resource{Name: fmt.Sprintf("shop.open.orders%d", i), Type: "table", DataClass: "internal", Tags: map[string]string{"domain": "sales"}, Comment: "Orders"}
		if i == 0 {
			r.Tags["tier"] = "gold"
			r.DataClass = "public"
		}
		if i == 3 {
			r.Type = "view"
		}
		add(r)
	}
	for i := 0; i < 6; i++ {
		add(model.Resource{Name: fmt.Sprintf("shop.closed.orders%d", i), Type: "table", DataClass: "confidential", Tags: map[string]string{"domain": "sales"}, Comment: "Secret orders"})
	}
	add(model.Resource{Name: "shop.open.pages", Type: "table", DataClass: "public", Comment: "Pages", Columns: []model.Column{{Name: "title", Type: "string"}}})
	add(model.Resource{Name: "shop.docs.manual", Type: "volume", DataClass: "public", Tags: map[string]string{"domain": "web"}})
	g := grants.NewStore(nil, nil)
	if err := g.Load(grants.Seed{
		Owners: map[string]string{"shop": "user:root", "shop.docs": "user:dora", "shop.open.pages": "group:web-team"},
		Grants: []grants.SeedGrant{
			{Securable: "shop.open", Grantee: "group:staff", Privileges: []grants.Privilege{grants.Browse}},
			{Securable: "shop.docs", Grantee: "group:staff", Privileges: []grants.Privilege{grants.Browse}},
			{Securable: "shop.open.pages", Grantee: "group:staff", Privileges: []grants.Privilege{grants.Select}},
			{Securable: "shop", Grantee: "group:auditors", Privileges: []grants.Privilege{grants.Browse}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return &Service{Authz: &authz.Authorizer{Grants: g, Objects: reg, Policies: policy.NewStore(model.DefaultLadder)}, Audit: log}, log
}

var (
	staff   = Caller{Principal: model.Principal{ID: "sam", Kind: model.KindUser, Groups: []string{"staff"}}}
	auditor = Caller{Principal: model.Principal{ID: "ann", Kind: model.KindUser, Groups: []string{"auditors"}}}
	nobody  = Caller{Principal: model.Principal{ID: "new", Kind: model.KindUser}}
)

func countOf(list []Count, value string) int {
	for _, c := range list {
		if c.Value == value {
			return c.Count
		}
	}
	return -1
}

func namesOf(p CatalogPage) string {
	var out []string
	for _, i := range p.Items {
		out = append(out, strings.TrimPrefix(i.Name, "shop."))
	}
	return strings.Join(out, ",")
}

// Requirement: Search filters carry counts. Scenario: Hidden objects do not change a count.
func TestHiddenObjectsDoNotChangeACount(t *testing.T) {
	svc, _ := catalogService(t)
	p, err := svc.Catalog(ctx, staff, CatalogQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Total != 6 || countOf(p.Tags, "domain=sales") != 4 {
		t.Fatalf("ten objects carry the tag, four are visible: total=%d tags=%v", p.Total, p.Tags)
	}
	if countOf(p.Classes, "confidential") != -1 || countOf(p.Owners, "user:root") != 4 || countOf(p.Types, "table") != 4 {
		t.Fatalf("no count may include a hidden object: %+v", p)
	}
	all, _ := svc.Catalog(ctx, auditor, CatalogQuery{})
	if all.Total != 12 || countOf(all.Tags, "domain=sales") != 10 || countOf(all.Classes, "confidential") != 6 {
		t.Fatalf("someone with BROWSE on everything sees all ten: %+v", all)
	}
	none, _ := svc.Catalog(ctx, nobody, CatalogQuery{})
	if none.Total != 0 || len(none.Items) != 0 || len(none.Tags)+len(none.Types)+len(none.Classes)+len(none.Owners) != 0 {
		t.Fatalf("a person with no grants sees nothing and no counts: %+v", none)
	}
}

// Requirement: Search honours BROWSE. Scenario: Object without BROWSE.
func TestSearchForAHiddenObjectIsEmpty(t *testing.T) {
	svc, _ := catalogService(t)
	p, _ := svc.Catalog(ctx, staff, CatalogQuery{Q: "shop.closed.orders3"})
	if p.Total != 0 || len(p.Items) != 0 || len(p.Tags) != 0 {
		t.Fatalf("%+v", p)
	}
	if p, _ := svc.Catalog(ctx, staff, CatalogQuery{Q: "Secret"}); p.Total != 0 {
		t.Fatal("a hidden object's description must not be findable")
	}
	if p, _ := svc.Catalog(ctx, staff, CatalogQuery{Classes: []string{"confidential"}}); p.Total != 0 {
		t.Fatal("a filter must not reveal hidden objects")
	}
}

// Scenario: Filters combine.
func TestFiltersCombine(t *testing.T) {
	svc, _ := catalogService(t)
	p, _ := svc.Catalog(ctx, staff, CatalogQuery{Classes: []string{"public"}})
	if namesOf(p) != "docs.manual,open.orders0,open.pages" {
		t.Fatalf("%s", namesOf(p))
	}
	// Each owner's count covers only objects of the picked class...
	if countOf(p.Owners, "user:root") != 1 || countOf(p.Owners, "user:dora") != 1 || countOf(p.Owners, "group:web-team") != 1 {
		t.Fatalf("owners: %v", p.Owners)
	}
	// ...while the class filter's own counts show what each class would leave.
	if countOf(p.Classes, "public") != 3 || countOf(p.Classes, "internal") != 3 {
		t.Fatalf("classes: %v", p.Classes)
	}
	// Values of one filter widen, different filters narrow, tags narrow.
	p, _ = svc.Catalog(ctx, staff, CatalogQuery{Types: []string{"view", "volume"}})
	if namesOf(p) != "docs.manual,open.orders3" {
		t.Fatalf("%s", namesOf(p))
	}
	p, _ = svc.Catalog(ctx, staff, CatalogQuery{Types: []string{"table"}, Owners: []string{"user:root"}, Tags: []string{"domain=sales", "tier=gold"}})
	if namesOf(p) != "open.orders0" || countOf(p.Tags, "domain=sales") != 1 {
		t.Fatalf("%s %v", namesOf(p), p.Tags)
	}
	if p, _ := svc.Catalog(ctx, staff, CatalogQuery{Tags: []string{"domain"}}); p.Total != 0 {
		t.Fatal("a tag filter without a value matches nothing")
	}
}

func TestCatalogTextPagesAndItems(t *testing.T) {
	svc, log := catalogService(t)
	p, _ := svc.Catalog(ctx, staff, CatalogQuery{Q: "  GOLD "})
	if namesOf(p) != "open.orders0" {
		t.Fatalf("text also matches tags: %s", namesOf(p))
	}
	it := p.Items[0]
	if it.Owner != "user:root" || it.Tags["tier"] != "gold" || it.Type != "table" || it.DataClass != "public" || it.Comment != "Orders" || it.Readable {
		t.Fatalf("%+v", it)
	}
	if p, _ := svc.Catalog(ctx, staff, CatalogQuery{Q: "title"}); namesOf(p) != "open.pages" || !p.Items[0].Readable || p.Items[0].Owner != "group:web-team" {
		t.Fatalf("columns are searched, and an object's own owner wins: %+v", p.Items)
	}
	// Paging keeps the total and the counts of the whole result.
	p, _ = svc.Catalog(ctx, staff, CatalogQuery{Offset: 4, Limit: 1})
	if p.Total != 6 || p.Offset != 4 || namesOf(p) != "open.orders3" || countOf(p.Tags, "domain=sales") != 4 {
		t.Fatalf("%+v", p)
	}
	if p, _ := svc.Catalog(ctx, staff, CatalogQuery{Offset: -5, Limit: 1000}); len(p.Items) != 6 || p.Offset != 0 {
		t.Fatalf("out-of-range paging falls back to the defaults: %+v", p)
	}
	if p, _ := svc.Catalog(ctx, staff, CatalogQuery{Offset: 50}); p.Total != 6 || len(p.Items) != 0 {
		t.Fatalf("%+v", p)
	}
	recs := records(t, log, audit.Filter{Action: "catalog.search"})
	if len(recs) != 5 || recs[0].Actor != "user:sam" || recs[0].Decision != "allow" || !strings.Contains(string(recs[0].Details), `"query":"gold"`) || !strings.Contains(string(recs[0].Details), `"results":1`) {
		t.Fatalf("every search is recorded: %+v", recs)
	}
}

// Requirement: No audit, no action.
func TestCatalogWithoutAuditIsRefused(t *testing.T) {
	svc, log := catalogService(t)
	_ = log.Close()
	if p, err := svc.Catalog(ctx, staff, CatalogQuery{}); !errors.Is(err, ErrAudit) || p.Total != 0 || p.Items != nil {
		t.Fatalf("%+v %v", p, err)
	}
	svc.Audit = nil
	if p, err := svc.Catalog(ctx, staff, CatalogQuery{}); err != nil || p.Total != 6 {
		t.Fatalf("%+v %v", p, err)
	}
}

func actionOf(p ObjectPage, name string) Action {
	for _, a := range p.Actions {
		if a.Name == name {
			return a
		}
	}
	return Action{Name: "(missing)"}
}

// Requirement: Allowed actions per object. Scenario: Reader opens an object page.
func TestReaderSeesTheObjectAndNoChangeActions(t *testing.T) {
	svc, log := catalogService(t)
	p, err := svc.Object(ctx, staff, "shop.open.orders0")
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "shop.open.orders0" || p.DataClass != "public" || p.Owner != "user:root" || p.Tags["tier"] != "gold" || p.Comment != "Orders" || p.Readable {
		t.Fatalf("%+v", p)
	}
	if a := actionOf(p, ActionChangeClass); a.Allowed || a.Reason != authz.ReasonNeedsModify {
		t.Fatalf("a reader is not offered a class change, and is told why: %+v", a)
	}
	// Scenario: a reader is offered the history and no edit.
	for _, name := range []string{ActionEditDescription, ActionChangeTags} {
		if a := actionOf(p, name); a.Allowed || a.Reason != authz.ReasonNeedsModify {
			t.Fatalf("%s: %+v", name, a)
		}
	}
	if a := actionOf(p, ActionRequestChange); !a.Allowed {
		t.Fatalf("a reader is offered a request to the owner: %+v", a)
	}
	if a := actionOf(p, ActionSeeHistory); !a.Allowed || len(p.Actions) != 5 {
		t.Fatalf("only actions that exist are listed, and history is one of them: %+v", p.Actions)
	}
	if strings.Join(p.TagDictionary["domain"], ",") != "sales,web" {
		t.Fatalf("dictionary: %v", p.TagDictionary)
	}
	if strings.Join(p.Classes, ",") != strings.Join(model.DefaultLadder, ",") {
		t.Fatalf("classes: %v", p.Classes)
	}
	// Columns of an object the person can read are described; of one they cannot, only named.
	pages, _ := svc.Object(ctx, staff, "shop.open.pages")
	if !pages.Readable || len(pages.Columns) != 1 || pages.Columns[0].Type != "string" {
		t.Fatalf("%+v", pages)
	}
	recs := records(t, log, audit.Filter{Action: "catalog.object"})
	if len(recs) != 2 || recs[0].Actor != "user:sam" || recs[0].Object != "shop.open.orders0" || recs[0].Decision != "allow" {
		t.Fatalf("%+v", recs)
	}
}

// Scenario: Owner opens their object.
func TestOwnerIsOfferedTheClassChange(t *testing.T) {
	svc, _ := catalogService(t)
	dora := Caller{Principal: model.Principal{ID: "dora", Kind: model.KindUser, Groups: []string{"staff"}}}
	p, err := svc.Object(ctx, dora, "shop.docs.manual")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{ActionChangeClass, ActionEditDescription, ActionChangeTags, ActionSeeHistory} {
		if a := actionOf(p, name); !a.Allowed || a.Reason != "" {
			t.Fatalf("%s: %+v", name, a)
		}
	}
	if a := actionOf(p, ActionRequestChange); a.Allowed || a.Reason != ReasonEditDirectly {
		t.Fatalf("whoever may edit is not offered a request: %+v", a)
	}
	text := "The manual"
	if changed, err := svc.Authz.Edit(dora.Principal, "shop.docs.manual", &text, nil); err != nil || !changed {
		t.Fatalf("what the page allows, the edit accepts: %v", err)
	}
	if _, err := svc.Authz.Edit(staff.Principal, "shop.docs.manual", &text, nil); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("what the page denies, the edit refuses: %v", err)
	}
	// The answer comes from the check the change itself applies.
	if _, err := svc.Authz.SetClass(dora.Principal, "shop.docs.manual", "internal"); err != nil {
		t.Fatalf("what the page allows, the action accepts: %v", err)
	}
	if _, err := svc.Authz.SetClass(staff.Principal, "shop.docs.manual", "personal"); err == nil {
		t.Fatal("what the page denies, the action refuses")
	}
	// An agent acting for the owner is not a person.
	agent := Caller{Principal: model.Principal{ID: "bot", Kind: model.KindServicePrincipal, Groups: []string{"staff"}, OnBehalfOf: &dora.Principal}}
	if p, err := svc.Object(ctx, agent, "shop.docs.manual"); err != nil || actionOf(p, ActionChangeClass).Reason != authz.ReasonNotAPerson || actionOf(p, ActionRequestChange).Allowed {
		t.Fatalf("%+v %v", p.Actions, err)
	}
}

// Scenario: Object without BROWSE.
func TestHiddenObjectAnswersLikeAMissingOne(t *testing.T) {
	svc, log := catalogService(t)
	_, hidden := svc.Object(ctx, staff, "shop.closed.orders1")
	_, missing := svc.Object(ctx, staff, "shop.closed.nothing")
	_, invalid := svc.Object(ctx, staff, "not a name")
	if !errors.Is(hidden, ErrNotFound) || hidden.Error() != missing.Error() || !errors.Is(invalid, ErrNotFound) {
		t.Fatalf("%v / %v / %v", hidden, missing, invalid)
	}
	recs := records(t, log, audit.Filter{Action: "catalog.object"})
	if len(recs) != 3 || recs[0].Decision != "deny" || recs[2].Object != "(invalid name)" {
		t.Fatalf("%+v", recs)
	}
	_ = log.Close()
	if _, err := svc.Object(ctx, staff, "shop.open.pages"); !errors.Is(err, ErrAudit) {
		t.Fatalf("no audit, no page: %v", err)
	}
	if _, err := svc.Object(ctx, staff, "shop.closed.orders1"); !errors.Is(err, ErrAudit) {
		t.Fatalf("no audit, no answer at all: %v", err)
	}
}

func TestMaskedColumnsOnTheObjectPage(t *testing.T) {
	svc, _ := service(t)
	p, err := svc.Object(ctx, Caller{Principal: hrUser}, "main.hr.candidates")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Readable || len(p.Columns) != 2 {
		t.Fatalf("%+v", p)
	}
	for _, c := range p.Columns {
		if c.Masked && (c.Type != "" || c.Tags != nil) {
			t.Fatalf("a masked column is named only: %+v", c)
		}
	}
	svc.Audit = nil
	if _, err := svc.Object(ctx, Caller{Principal: hrUser}, "main.hr.candidates"); err != nil {
		t.Fatal(err)
	}
}
