package mcpserver

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/brain"
	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/policy"
	"github.com/sanyaden/ostrog/internal/tags"
)

func service(t *testing.T) (*brain.Service, *audit.Log) {
	t.Helper()
	reg, _ := tags.NewRegistry(tags.Config{Tags: []tags.TagDef{{Key: "pii", Values: []string{"email"}}}}, nil)
	reg.Register(model.Resource{Name: "main.hr.candidates", DataClass: "personal", Comment: "candidates",
		Columns: []model.Column{{Name: "name", Type: "string"}, {Name: "email", Type: "string", Tags: map[string]string{"pii": "email"}}}})
	reg.Register(model.Resource{Name: "main.web.pages", DataClass: "public", Comment: "public pages"})
	reg.Register(model.Resource{Name: "main.finance.ledger", DataClass: "confidential", Comment: "ledger"})
	g := grants.NewStore(nil, nil)
	g.SetOwner("main", "root")
	root := model.Principal{ID: "root"}
	g.Grant(root, "main.hr", "hr", grants.Select)
	g.Grant(root, "main.web", "staff", grants.Select)
	g.Grant(root, "main.hr", "agents", grants.Browse)
	g.Grant(root, "main.web", "agents", grants.Select)
	ps := policy.NewStore(model.DefaultLadder)
	src, _ := os.ReadFile("../../examples/policies.yaml")
	if _, err := ps.Apply(src); err != nil {
		t.Fatal(err)
	}
	log, _ := audit.Open(":memory:")
	t.Cleanup(func() { log.Close() })
	return &brain.Service{Authz: &authz.Authorizer{Grants: g, Objects: reg, Policies: ps}, Audit: log}, log
}

func connect(t *testing.T, srv *mcp.Server) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	ct, st := mcp.NewInMemoryTransports()
	if _, err := srv.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	cs, err := c.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

var (
	hrUser  = model.Principal{ID: "hr1", Kind: model.KindUser, Groups: []string{"hr", "staff"}}
	webUser = model.Principal{ID: "w1", Kind: model.KindUser, Groups: []string{"staff"}}
)

func agentFor(u model.Principal) model.Principal {
	return model.Principal{ID: "agent-1", Kind: model.KindServicePrincipal, Groups: []string{"agents"}, OnBehalfOf: &u}
}

func TestToolListShowsOnlyEnabledTools(t *testing.T) {
	svc, _ := service(t)
	cs := connect(t, New(svc, agentFor(hrUser), []string{ToolSearch, ToolGet}))
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Tools) != 2 {
		t.Fatalf("want 2 tools, got %d", len(res.Tools))
	}
	for _, tool := range res.Tools {
		if tool.Name == ToolQuery {
			t.Fatal("query was not enabled")
		}
	}
}

func search(t *testing.T, cs *mcp.ClientSession, q string) []brain.Asset {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: ToolSearch, Arguments: map[string]any{"query": q}})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("tool error: %+v", res.Content)
	}
	b, _ := json.Marshal(res.StructuredContent)
	var out struct {
		Assets []brain.Asset `json:"assets"`
	}
	json.Unmarshal(b, &out)
	return out.Assets
}

func TestSearchReturnsOnlyWhatUserMaySee(t *testing.T) {
	svc, _ := service(t)
	got := search(t, connect(t, New(svc, agentFor(webUser), nil)), "")
	if len(got) != 1 || got[0].Name != "main.web.pages" {
		t.Fatalf("web user should see only public pages: %+v", got)
	}
	got = search(t, connect(t, New(svc, agentFor(hrUser), nil)), "candidates")
	if len(got) != 1 {
		t.Fatalf("hr user should find candidates: %+v", got)
	}
	a := got[0]
	if a.Readable {
		t.Fatal("agent lacks SELECT on hr, so the asset is not readable through it")
	}
	for _, c := range a.Columns {
		if c.Type != "" {
			t.Fatalf("columns of an unreadable asset must not be described beyond names: %+v", c)
		}
	}
}

func TestGetHidesInvisibleObjectsAndAudits(t *testing.T) {
	svc, log := service(t)
	cs := connect(t, New(svc, agentFor(webUser), nil))
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: ToolGet, Arguments: map[string]any{"name": "main.finance.ledger"}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatal("ledger must not be visible")
	}
	recs, _ := log.Query(context.Background(), audit.Filter{Actor: "agent-1", OnBehalfOf: "w1", Action: "mcp.get_asset"})
	if len(recs) != 1 || recs[0].Decision != "deny" {
		t.Fatalf("denied call must be audited: %+v", recs)
	}
}

func TestQueryWithoutGatewayIsRefusedAndTraced(t *testing.T) {
	svc, log := service(t)
	cs := connect(t, New(svc, agentFor(webUser), nil))
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: ToolQuery, Arguments: map[string]any{"sql": "select 1"}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatal("query without a gateway must fail")
	}
	recs, _ := log.Query(context.Background(), audit.Filter{Actor: "agent-1"})
	if len(recs) == 0 {
		t.Fatal("call must be traced")
	}
	var d map[string]any
	json.Unmarshal(recs[len(recs)-1].Details, &d)
	if _, ok := d["duration_ms"]; !ok {
		t.Fatal("trace must include duration")
	}
}
