package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/policy"
	"github.com/sanyaden/ostrog/internal/tags"
)

type fixture struct {
	authz *authz.Authorizer
	log   *audit.Log
	users map[string]model.Principal
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	reg, err := tags.NewRegistry(tags.Config{Tags: []tags.TagDef{{Key: "pii", Values: []string{"email"}}, {Key: "domain", Values: []string{"sales", "hr"}}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	reg.Register(model.Resource{Name: "main.sales.orders", DataClass: "internal", Tags: map[string]string{"domain": "sales"},
		Columns: []model.Column{{Name: "id"}, {Name: "region"}, {Name: "email", Tags: map[string]string{"pii": "email"}}}})
	reg.Register(model.Resource{Name: "main.web.pages", DataClass: "public"})
	g := grants.NewStore(nil, nil)
	g.SetOwner("main", "root")
	g.Grant(model.Principal{ID: "root"}, "main", "staff", grants.Select)
	ps := policy.NewStore(model.DefaultLadder)
	src, _ := os.ReadFile("../../examples/policies.yaml")
	if _, err := ps.Apply(src); err != nil {
		t.Fatal(err)
	}
	log, _ := audit.Open(":memory:")
	t.Cleanup(func() { log.Close() })
	return &fixture{
		authz: &authz.Authorizer{Grants: g, Objects: reg, Policies: ps},
		log:   log,
		users: map[string]model.Principal{
			"eu-rep":  {ID: "eu-rep", Groups: []string{"staff", "sales"}, Attributes: map[string]string{"region": "EU"}},
			"no-attr": {ID: "no-attr", Groups: []string{"staff", "sales"}},
			"guest":   {ID: "guest"},
			"agent":   {ID: "agent", Kind: model.KindServicePrincipal, Groups: []string{"staff"}},
		},
	}
}

func (f *fixture) trino() *Trino {
	return &Trino{Authz: f.authz, Audit: f.log, Resolve: func(id string) (model.Principal, error) {
		p, ok := f.users[id]
		if !ok {
			return model.Principal{}, os.ErrNotExist
		}
		return p, nil
	}}
}

func call(t *testing.T, h http.HandlerFunc, body string) any {
	t.Helper()
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
	var out struct {
		Result any `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad response %q: %v", rec.Body.String(), err)
	}
	return out.Result
}

func selectInput(user, table string, extra string) string {
	return `{"input":{"context":{"identity":{"user":"` + user + `"` + extra + `},"queryId":"q1"},
	"action":{"operation":"SelectFromColumns","resource":{"table":{"catalogName":"main","schemaName":"sales","tableName":"` + table + `","columns":["id","email"]}}}}}`
}

func TestReadThroughGatewayAppliesFilterAndMask(t *testing.T) {
	f := newFixture(t)
	tr := f.trino()
	if got := call(t, tr.Allow, selectInput("eu-rep", "orders", "")); got != true {
		t.Fatalf("select should be allowed, got %v", got)
	}
	filters := call(t, tr.RowFilters, selectInput("eu-rep", "orders", "")).([]any)
	if len(filters) != 1 || filters[0].(map[string]any)["expression"] != "region = 'EU'" {
		t.Fatalf("unexpected filters %v", filters)
	}
	masks := call(t, tr.ColumnMasks, `{"input":{"context":{"identity":{"user":"eu-rep"}},"action":{"operation":"GetColumnMask","filterResources":[
		{"column":{"catalogName":"main","schemaName":"sales","tableName":"orders","columnName":"id"}},
		{"column":{"catalogName":"main","schemaName":"sales","tableName":"orders","columnName":"email"}}]}}}`).([]any)
	if len(masks) != 1 {
		t.Fatalf("only email should be masked: %v", masks)
	}
	m := masks[0].(map[string]any)
	if m["index"].(float64) != 1 || !strings.Contains(m["viewExpression"].(map[string]any)["expression"].(string), "regexp_replace") {
		t.Fatalf("unexpected mask %v", m)
	}
	recs, _ := f.log.Query(context.Background(), audit.Filter{Actor: "eu-rep"})
	if len(recs) < 3 {
		t.Fatalf("every gateway decision must be audited, got %d", len(recs))
	}
}

func TestDeniedReadGetsNothing(t *testing.T) {
	f := newFixture(t)
	tr := f.trino()
	if got := call(t, tr.Allow, selectInput("guest", "orders", "")); got != false {
		t.Fatal("guest has no SELECT")
	}
	filters := call(t, tr.RowFilters, selectInput("no-attr", "orders", "")).([]any)
	if filters[0].(map[string]any)["expression"] != "false" {
		t.Fatalf("missing attribute must fail closed: %v", filters)
	}
	if got := call(t, tr.Allow, selectInput("eu-rep", "unregistered", "")); got != false {
		t.Fatal("unregistered table must be denied")
	}
}

func TestAgentCredentialCombinesAgentAndUser(t *testing.T) {
	f := newFixture(t)
	tr := f.trino()
	got := call(t, tr.Allow, selectInput("eu-rep", "orders", `,"extraCredentials":{"ostrog_agent":"agent"}`))
	if got != true {
		t.Fatal("agent with staff group acting for eu-rep should be allowed")
	}
	filters := call(t, tr.RowFilters, selectInput("eu-rep", "orders", `,"extraCredentials":{"ostrog_agent":"agent"}`)).([]any)
	if len(filters) != 1 || filters[0].(map[string]any)["expression"] != "region = 'EU'" {
		t.Fatalf("agent must see the user's region only: %v", filters)
	}
	recs, _ := f.log.Query(context.Background(), audit.Filter{Actor: "agent", OnBehalfOf: "eu-rep"})
	if len(recs) == 0 {
		t.Fatal("agent call must be audited with the user")
	}
}

func TestWriteOperationsDenied(t *testing.T) {
	f := newFixture(t)
	in := `{"input":{"context":{"identity":{"user":"eu-rep"}},"action":{"operation":"InsertIntoTable","resource":{"table":{"catalogName":"main","schemaName":"sales","tableName":"orders"}}}}}`
	if call(t, f.trino().Allow, in) != false {
		t.Fatal("writes must be denied through the gateway")
	}
}

func TestGuardRefusesCredentialsForProtectedTables(t *testing.T) {
	f := newFixture(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/tables/main.sales.orders"):
			w.Write([]byte(`{"name":"orders","catalog_name":"main","schema_name":"sales","table_id":"t-1"}`))
		case strings.HasSuffix(r.URL.Path, "/tables"):
			w.Write([]byte(`{"tables":[{"name":"pages","catalog_name":"main","schema_name":"web","table_id":"t-2"}]}`))
		case strings.HasSuffix(r.URL.Path, "/temporary-table-credentials"):
			w.Write([]byte(`{"aws_temp_credentials":{"access_key_id":"x"}}`))
		default:
			w.Write([]byte(`{}`))
		}
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	guard := httptest.NewServer(NewGuard(u, f.authz, f.log))
	defer guard.Close()
	base := guard.URL + "/api/2.1/unity-catalog"

	creds := func(id string) int {
		resp, err := http.Post(base+"/temporary-table-credentials", "application/json", bytes.NewBufferString(`{"table_id":"`+id+`","operation":"READ"}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := creds("t-1"); code != http.StatusForbidden {
		t.Fatalf("unknown id must be refused, got %d", code)
	}
	http.Get(base + "/tables/main.sales.orders")
	http.Get(base + "/tables?catalog_name=main&schema_name=web")
	if code := creds("t-1"); code != http.StatusForbidden {
		t.Fatalf("masked table must be refused, got %d", code)
	}
	if code := creds("t-2"); code != http.StatusOK {
		t.Fatalf("plain public table should get credentials, got %d", code)
	}
	resp, _ := http.Post(base+"/temporary-path-credentials", "application/json", strings.NewReader(`{"url":"s3://b/x"}`))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatal("path credentials are off by default")
	}
	recs, _ := f.log.Query(context.Background(), audit.Filter{Action: "guard.credentials"})
	if len(recs) < 3 {
		t.Fatalf("refusals must be audited, got %d", len(recs))
	}
}

func TestPolicyAddedLaterStopsVending(t *testing.T) {
	f := newFixture(t)
	if ok, _ := f.authz.MayVendCredentials("main.web.pages"); !ok {
		t.Fatal("public table should be vendable")
	}
	src := "version: 1\npolicies:\n  - {id: web-filter, effect: row_filter, row_filter: \"1=1\", match: {names: [\"main.web.*\"]}}\n"
	if _, err := f.authz.Policies.Apply([]byte(src)); err != nil {
		t.Fatal(err)
	}
	if ok, _ := f.authz.MayVendCredentials("main.web.pages"); ok {
		t.Fatal("vending must stop once a filter applies")
	}
}
