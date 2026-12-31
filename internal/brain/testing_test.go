package brain

import (
	"context"
	"os"
	"testing"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/policy"
	"github.com/sanyaden/ostrog/internal/tags"
)

func service(t *testing.T) (*Service, *audit.Log) {
	t.Helper()
	reg, err := tags.NewRegistry(tags.Config{Tags: []tags.TagDef{{Key: "pii", Values: []string{"email"}}, {Key: "domain", Values: []string{"sales"}}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []model.Resource{
		{Name: "main.hr.candidates", Type: "table", DataClass: "personal", Comment: "Job candidates",
			Columns: []model.Column{{Name: "name", Type: "string"}, {Name: "email", Type: "string", Tags: map[string]string{"pii": "email"}}}},
		{Name: "main.web.pages", Type: "table", DataClass: "public", Comment: "Public pages", Columns: []model.Column{{Name: "title", Type: "string"}}},
		{Name: "main.finance.ledger", Type: "table", DataClass: "confidential", Comment: "Ledger", Columns: []model.Column{{Name: "amount", Type: "decimal"}}},
		{Name: "main.sales.orders", Type: "table", DataClass: "internal", Tags: map[string]string{"domain": "sales"}, Columns: []model.Column{{Name: "region", Type: "string"}}},
	} {
		if _, err := reg.Register(r); err != nil {
			t.Fatal(err)
		}
	}
	g := grants.NewStore(nil, nil)
	if err := g.Load(grants.Seed{
		Owners: map[string]string{"main": "user:root"},
		Grants: []grants.SeedGrant{
			{Securable: "main.hr", Grantee: "group:hr", Privileges: []grants.Privilege{grants.Select}},
			{Securable: "main.web", Grantee: "group:staff", Privileges: []grants.Privilege{grants.Select}},
			{Securable: "main.sales", Grantee: "group:staff", Privileges: []grants.Privilege{grants.Select}},
			{Securable: "main.hr", Grantee: "group:agents", Privileges: []grants.Privilege{grants.Browse}},
			{Securable: "main.web", Grantee: "group:agents", Privileges: []grants.Privilege{grants.Select}},
			{Securable: "main.sales", Grantee: "group:agents", Privileges: []grants.Privilege{grants.Select}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	ps := policy.NewStore(model.DefaultLadder)
	src, _ := os.ReadFile("../testdata/policies.yaml")
	if _, err := ps.Apply(src); err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return &Service{Authz: &authz.Authorizer{Grants: g, Objects: reg, Policies: ps}, Audit: log}, log
}

var (
	hrUser  = model.Principal{ID: "hr1", Kind: model.KindUser, Groups: []string{"hr", "staff"}}
	webUser = model.Principal{ID: "w1", Kind: model.KindUser, Groups: []string{"staff"}, Attributes: map[string]string{"region": "EU"}}
)

func callerFor(u model.Principal) Caller {
	return Caller{Principal: model.Principal{ID: "agent-1", Kind: model.KindServicePrincipal, Groups: []string{"agents"}, OnBehalfOf: &u}, Session: "sess-1"}
}

func records(t *testing.T, log *audit.Log, f audit.Filter) []audit.Record {
	t.Helper()
	recs, err := log.Query(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

// find is Search for a test that needs the assets only.
func find(svc *Service, c Caller, q string, limit int) ([]Asset, error) {
	r, err := svc.Search(ctx, c, SearchQuery{Text: q, Limit: limit})
	return r.Assets, err
}
