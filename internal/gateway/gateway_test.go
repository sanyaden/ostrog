package gateway

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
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
	"github.com/sanyaden/ostrog/internal/shared"
	"github.com/sanyaden/ostrog/internal/tags"
	"time"
)

type fixture struct {
	authz  *authz.Authorizer
	log    *audit.Log
	users  map[string]model.Principal
	agents map[string]model.Principal
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	reg, err := tags.NewRegistry(tags.Config{Tags: []tags.TagDef{{Key: "pii", Values: []string{"email"}}, {Key: "domain", Values: []string{"sales", "hr"}}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []model.Resource{
		{Name: "main.sales.orders", DataClass: "internal", Tags: map[string]string{"domain": "sales"},
			Columns: []model.Column{{Name: "id"}, {Name: "region"}, {Name: "email", Tags: map[string]string{"pii": "email"}}}},
		{Name: "main.web.pages", DataClass: "public", Columns: []model.Column{{Name: "title"}}},
		{Name: "main.hr.candidates", DataClass: "personal", Columns: []model.Column{{Name: "name"}}},
		{Name: "main.ml.scorer", Type: "model", DataClass: "public", Columns: []model.Column{{Name: "n/a"}}},
	} {
		if _, err := reg.Register(r); err != nil {
			t.Fatal(err)
		}
	}
	g := grants.NewStore(nil, nil)
	if err := g.Load(grants.Seed{
		Owners: map[string]string{"main": "user:root"},
		Grants: []grants.SeedGrant{
			{Securable: "main", Grantee: "group:staff", Privileges: []grants.Privilege{grants.Select}},
			{Securable: "main.web", Grantee: "group:visitors", Privileges: []grants.Privilege{grants.Browse}},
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
	u := func(id string, attrs map[string]string, groups ...string) model.Principal {
		return model.Principal{ID: id, Kind: model.KindUser, Groups: groups, Attributes: attrs}
	}
	return &fixture{
		authz: &authz.Authorizer{Grants: g, Objects: reg, Policies: ps},
		log:   log,
		users: map[string]model.Principal{
			"eu-rep":   u("eu-rep", map[string]string{"region": "EU"}, "staff", "sales"),
			"no-attr":  u("no-attr", nil, "staff", "sales"),
			"guest":    u("guest", nil),
			"visitor":  u("visitor", nil, "visitors"),
			"recruit":  u("recruit", map[string]string{"region": "EU"}, "staff", "recruiting"),
			"engineer": u("engineer", map[string]string{"region": "EU"}, "staff"),
		},
		agents: map[string]model.Principal{
			"agent":     {ID: "agent", Kind: model.KindServicePrincipal, Groups: []string{"staff"}},
			"hr-agent":  {ID: "hr-agent", Kind: model.KindServicePrincipal, Groups: []string{"staff", "recruiting"}},
			"lone-wolf": {ID: "lone-wolf", Kind: model.KindServicePrincipal},
		},
	}
}

func resolver(m map[string]model.Principal) Resolver {
	return func(id string) (model.Principal, error) {
		p, ok := m[id]
		if !ok {
			return model.Principal{}, errors.New("unknown principal " + id)
		}
		return p, nil
	}
}

func (f *fixture) trino() *Trino {
	return &Trino{Authz: f.authz, Audit: f.log, Users: resolver(f.users), Agents: resolver(f.agents)}
}

func (f *fixture) records(t *testing.T, flt audit.Filter) []audit.Record {
	t.Helper()
	recs, err := f.log.Query(context.Background(), flt)
	if err != nil {
		t.Fatal(err)
	}
	return recs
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

func input(user, extra, action string) string {
	return `{"input":{"context":{"identity":{"user":"` + user + `","groups":["security","staff","recruiting"]` + extra + `},"queryId":"q1"},"action":` + action + `}}`
}

func table(op, cat, schema, tbl string) string {
	return `{"operation":"` + op + `","resource":{"table":{"catalogName":"` + cat + `","schemaName":"` + schema + `","tableName":"` + tbl + `","columns":["id","email"]}}}`
}

func masksFor(cols ...string) string {
	var parts []string
	for _, c := range cols {
		parts = append(parts, `{"column":{"catalogName":"main","schemaName":"sales","tableName":"orders","columnName":"`+c+`","columnType":"varchar(64)"}}`)
	}
	return `{"operation":"GetColumnMask","filterResources":[` + strings.Join(parts, ",") + `]}`
}

const agentCred = `,"extraCredentials":{"ostrog_agent":"%s"}`

func withAgent(id string) string { return strings.Replace(agentCred, "%s", id, 1) }

// Scenario: Read through the gateway. Scenario: Several filters.
func TestReadThroughGatewayAppliesFilterAndMask(t *testing.T) {
	f := newFixture(t)
	tr := f.trino()
	if got := call(t, tr.Allow, input("eu-rep", "", table("SelectFromColumns", "main", "sales", "orders"))); got != true {
		t.Fatalf("allow = %v", got)
	}
	filters := call(t, tr.RowFilters, input("eu-rep", "", table("GetRowFilters", "main", "sales", "orders"))).([]any)
	if len(filters) != 1 || filters[0].(map[string]any)["expression"] != "region = 'EU'" {
		t.Fatalf("row filters = %v", filters)
	}
	masks := call(t, tr.ColumnMasks, input("eu-rep", "", masksFor("id", "EMAIL"))).([]any)
	if len(masks) != 1 {
		t.Fatalf("only the tagged column is masked: %v", masks)
	}
	m := masks[0].(map[string]any)
	if m["index"] != float64(1) || m["viewExpression"].(map[string]any)["expression"] != `CAST(regexp_replace("email", '^[^@]+', '***') AS varchar(64))` {
		t.Fatalf("mask = %v", m)
	}
	recs := f.records(t, audit.Filter{Actor: "user:eu-rep"})
	if len(recs) != 3 || recs[0].Action != "gateway.SelectFromColumns" || recs[0].Decision != "allow" || recs[0].RequestID != "q1" ||
		recs[0].Object != "main.sales.orders" || len(recs[0].Policies) == 0 {
		t.Fatalf("every call must be audited with its policies: %+v", recs)
	}
}

func TestDeniedReadGetsNothing(t *testing.T) {
	f := newFixture(t)
	tr := f.trino()
	for _, who := range []string{"guest", "no-attr", "stranger"} {
		if got := call(t, tr.Allow, input(who, "", table("SelectFromColumns", "main", "sales", "orders"))); got != false {
			t.Fatalf("%s must be denied", who)
		}
		filters := call(t, tr.RowFilters, input(who, "", table("GetRowFilters", "main", "sales", "orders"))).([]any)
		if len(filters) != 1 || filters[0].(map[string]any)["expression"] != "false" {
			t.Fatalf("%s: a denied read gets a filter that matches nothing: %v", who, filters)
		}
		masks := call(t, tr.ColumnMasks, input(who, "", masksFor("id", "email"))).([]any)
		if len(masks) != 2 {
			t.Fatalf("%s: every column of a denied read is masked: %v", who, masks)
		}
		for _, m := range masks {
			if m.(map[string]any)["viewExpression"].(map[string]any)["expression"] != "NULL" {
				t.Fatalf("%s: mask = %v", who, m)
			}
		}
	}
	recs := f.records(t, audit.Filter{Actor: "unknown:stranger"})
	if len(recs) != 3 || recs[0].Decision != "deny" {
		t.Fatalf("calls of unknown identities are audited too: %+v", recs)
	}
	recs = f.records(t, audit.Filter{Actor: "user:no-attr", Action: "gateway.SelectFromColumns"})
	if len(recs) != 1 || recs[0].Policies[0] != "sales-by-region" || !strings.Contains(string(recs[0].Details), "missing principal.attr.region") {
		t.Fatalf("the audit record names the policy and the reason: %+v", recs)
	}
	// Unregistered and unmapped tables.
	if call(t, tr.Allow, input("eu-rep", "", table("SelectFromColumns", "main", "sales", "ghost"))) != false {
		t.Fatal("an unregistered table must be denied")
	}
	if call(t, tr.Allow, input("eu-rep", "", table("SelectFromColumns", "main", "sa les", "orders"))) != false {
		t.Fatal("a malformed name must be denied")
	}
	masks := call(t, tr.ColumnMasks, input("eu-rep", "", `{"operation":"GetColumnMask","filterResources":[{"column":{"catalogName":"main","schemaName":"a b","tableName":"x","columnName":"c"}},{"table":{}}]}`)).([]any)
	if len(masks) != 1 || masks[0].(map[string]any)["viewExpression"].(map[string]any)["expression"] != "NULL" {
		t.Fatalf("a column of a malformed table name is masked: %v", masks)
	}
}

// Groups claimed by the engine are ignored; only the directory counts.
func TestGroupsFromTrinoAreIgnored(t *testing.T) {
	f := newFixture(t)
	if got := call(t, f.trino().Allow, input("engineer", "", table("SelectFromColumns", "main", "hr", "candidates"))); got != false {
		t.Fatal("groups sent by the engine must not grant access")
	}
}

// Scenario: Agent acting for a user (through the gateway).
func TestAgentCredentialCombinesAgentAndUser(t *testing.T) {
	f := newFixture(t)
	tr := f.trino()
	if got := call(t, tr.Allow, input("eu-rep", withAgent("agent"), table("SelectFromColumns", "main", "sales", "orders"))); got != true {
		t.Fatal("agent and user both hold SELECT")
	}
	recs := f.records(t, audit.Filter{Actor: "sp:agent"})
	if len(recs) != 1 || recs[0].OnBehalfOf != "user:eu-rep" {
		t.Fatalf("one record names the agent and the user: %+v", recs)
	}
	if call(t, tr.Allow, input("eu-rep", withAgent("lone-wolf"), table("SelectFromColumns", "main", "sales", "orders"))) != false {
		t.Fatal("an agent without its own grant must be denied")
	}
	if call(t, tr.Allow, input("eu-rep", withAgent("ghost"), table("SelectFromColumns", "main", "sales", "orders"))) != false {
		t.Fatal("an unknown agent must be denied")
	}
	if call(t, tr.Allow, input("eu-rep", withAgent("eu-rep"), table("SelectFromColumns", "main", "sales", "orders"))) != false {
		t.Fatal("a user id is not an agent")
	}
	if call(t, tr.Allow, input("recruit", withAgent("agent"), table("SelectFromColumns", "main", "hr", "candidates"))) != false {
		t.Fatal("the agent is not in recruiting")
	}
	if call(t, tr.Allow, input("recruit", withAgent("hr-agent"), table("SelectFromColumns", "main", "hr", "candidates"))) != true {
		t.Fatal("both are in recruiting")
	}
	if call(t, tr.Allow, input("agent", "", table("SelectFromColumns", "main", "sales", "orders"))) != false {
		t.Fatal("a service principal cannot pose as the Trino user")
	}
}

func TestWriteOperationsDenied(t *testing.T) {
	f := newFixture(t)
	tr := f.trino()
	for _, op := range []string{"InsertIntoTable", "DeleteFromTable", "DropTable", "CreateTable", "UpdateTableColumns", "SetSystemSessionProperty",
		"ExecuteFunction", "KillQueryOwnedBy", "CreateViewWithSelectFromColumns", "ReadSystemInformation", "bad op!"} {
		if got := call(t, tr.Allow, input("eu-rep", "", table(op, "main", "sales", "orders"))); got != false {
			t.Fatalf("%s must be denied", op)
		}
	}
	recs := f.records(t, audit.Filter{Action: "gateway.DropTable"})
	if len(recs) != 1 || recs[0].Decision != "deny" {
		t.Fatalf("refused operations are audited: %+v", recs)
	}
	if recs := f.records(t, audit.Filter{Action: "gateway.invalid"}); len(recs) != 1 {
		t.Fatal("an operation name that is not a plain word is recorded as invalid")
	}
}

func TestMetadataOperations(t *testing.T) {
	f := newFixture(t)
	tr := f.trino()
	tr.Catalogs = map[string]string{"lake": "main"}
	cat := func(op, name string) string {
		return `{"operation":"` + op + `","resource":{"catalog":{"name":"` + name + `"}}}`
	}
	sch := func(op, c, s string) string {
		return `{"operation":"` + op + `","resource":{"schema":{"catalogName":"` + c + `","schemaName":"` + s + `"}}}`
	}
	cases := []struct {
		user, action string
		want         bool
	}{
		{"eu-rep", `{"operation":"ExecuteQuery"}`, true},
		{"stranger", `{"operation":"ExecuteQuery"}`, false},
		{"eu-rep", cat("AccessCatalog", "lake"), true},
		{"eu-rep", cat("FilterCatalogs", "system"), false},
		{"eu-rep", cat("ShowSchemas", "lake"), true},
		{"eu-rep", cat("ShowSchemas", "system"), false},
		{"eu-rep", `{"operation":"AccessCatalog","resource":{}}`, false},
		{"eu-rep", `{"operation":"ShowSchemas","resource":{}}`, false},
		{"eu-rep", `{"operation":"ShowTables","resource":{}}`, false},
		{"eu-rep", `{"operation":"FilterTables","resource":{}}`, false},
		{"eu-rep", `{"operation":"SelectFromColumns","resource":{}}`, false},
		{"visitor", sch("FilterSchemas", "lake", "web"), true},
		{"visitor", sch("FilterSchemas", "lake", "hr"), false},
		{"visitor", sch("ShowTables", "lake", "information_schema"), true},
		{"visitor", sch("ShowTables", "system", "runtime"), false},
		{"visitor", table("FilterTables", "lake", "web", "pages"), true},
		{"visitor", table("ShowColumns", "lake", "web", "pages"), true},
		{"visitor", table("FilterColumns", "lake", "sales", "orders"), false},
		{"visitor", table("FilterTables", "lake", "information_schema", "tables"), true},
		{"visitor", table("SelectFromColumns", "lake", "information_schema", "columns"), true},
		{"visitor", table("SelectFromColumns", "system", "information_schema", "columns"), false},
		{"visitor", table("SelectFromColumns", "lake", "web", "pages"), false},
		{"visitor", table("SelectFromColumns", "main", "web", "pages"), false},
		{"eu-rep", table("SelectFromColumns", "lake", "web", "pages"), true},
		{"eu-rep", table("SelectFromColumns", "system", "runtime", "queries"), false},
	}
	for i, c := range cases {
		if got := call(t, tr.Allow, input(c.user, "", c.action)); got != c.want {
			t.Errorf("case %d (%s %s) = %v, want %v", i, c.user, c.action, got, c.want)
		}
	}
	if got := call(t, tr.RowFilters, input("visitor", "", table("GetRowFilters", "lake", "information_schema", "tables"))).([]any); len(got) != 0 {
		t.Fatalf("metadata views take no row filter: %v", got)
	}
	if got := call(t, tr.RowFilters, input("visitor", "", `{"operation":"GetRowFilters","resource":{}}`)).([]any); len(got) != 1 {
		t.Fatal("a row filter request without a table matches nothing")
	}
	masks := call(t, tr.ColumnMasks, input("visitor", "", `{"operation":"GetColumnMask","filterResources":[{"column":{"catalogName":"lake","schemaName":"information_schema","tableName":"tables","columnName":"table_name"}}]}`)).([]any)
	if len(masks) != 0 {
		t.Fatalf("metadata views take no mask: %v", masks)
	}
}

func TestImpersonationOnlyForServiceIdentity(t *testing.T) {
	f := newFixture(t)
	tr := f.trino()
	tr.ServiceUsers = []string{"ostrog-mcp"}
	imp := func(target string) string {
		return `{"operation":"ImpersonateUser","resource":{"user":{"user":"` + target + `"}}}`
	}
	if call(t, tr.Allow, input("ostrog-mcp", "", imp("eu-rep"))) != true {
		t.Fatal("the service identity may run queries as an active user")
	}
	if call(t, tr.Allow, input("ostrog-mcp", "", imp("ghost"))) != false {
		t.Fatal("impersonating an unknown user must be refused")
	}
	if call(t, tr.Allow, input("eu-rep", "", imp("recruit"))) != false {
		t.Fatal("a user must not impersonate another user")
	}
	if call(t, tr.Allow, input("ostrog-mcp", "", `{"operation":"ImpersonateUser","resource":{}}`)) != false {
		t.Fatal("impersonation without a target must be refused")
	}
	recs := f.records(t, audit.Filter{Action: "gateway.ImpersonateUser"})
	if len(recs) != 4 || recs[0].Actor != "service:ostrog-mcp" || recs[0].Object != "eu-rep" || recs[0].Decision != "allow" || recs[2].Actor != "unknown:eu-rep" {
		t.Fatalf("impersonation is audited: %+v", recs)
	}
}

// No audit, no access.
func TestAuditFailureDenies(t *testing.T) {
	f := newFixture(t)
	tr := f.trino()
	tr.ServiceUsers = []string{"ostrog-mcp"}
	_ = f.log.Close()
	if call(t, tr.Allow, input("eu-rep", "", table("SelectFromColumns", "main", "web", "pages"))) != false {
		t.Fatal("a read that cannot be audited must be denied")
	}
	if call(t, tr.Allow, input("ostrog-mcp", "", `{"operation":"ImpersonateUser","resource":{"user":{"user":"eu-rep"}}}`)) != false {
		t.Fatal("impersonation that cannot be audited must be denied")
	}
	filters := call(t, tr.RowFilters, input("eu-rep", "", table("GetRowFilters", "main", "web", "pages"))).([]any)
	if len(filters) != 1 || filters[0].(map[string]any)["expression"] != "false" {
		t.Fatalf("filters = %v", filters)
	}
	masks := call(t, tr.ColumnMasks, input("eu-rep", "", masksFor("id"))).([]any)
	if len(masks) != 1 || masks[0].(map[string]any)["viewExpression"].(map[string]any)["expression"] != "NULL" {
		t.Fatalf("masks = %v", masks)
	}
	tr.Audit = nil
	if call(t, tr.Allow, input("eu-rep", "", table("SelectFromColumns", "main", "web", "pages"))) != true {
		t.Fatal("without an audit log configured the gateway still answers")
	}
}

func TestBadRequests(t *testing.T) {
	tr := newFixture(t).trino()
	for _, h := range []http.HandlerFunc{tr.Allow, tr.RowFilters, tr.ColumnMasks} {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{not json")))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("malformed body: status %d", rec.Code)
		}
		rec = httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"input":"`+strings.Repeat("x", 2<<20)+`"}`)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("oversized body: status %d", rec.Code)
		}
	}
}

func TestRegisterAndPathKey(t *testing.T) {
	f := newFixture(t)
	body := input("eu-rep", "", `{"operation":"ExecuteQuery"}`)
	post := func(h http.Handler, path string) int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
		return rec.Code
	}
	open := http.NewServeMux()
	f.trino().Register(open)
	for _, p := range []string{"/v1/data/trino/allow", "/v1/data/trino/rowFilters", "/v1/data/trino/columnMask"} {
		if post(open, p) != http.StatusOK {
			t.Fatalf("%s not served", p)
		}
	}
	keyed := http.NewServeMux()
	tr := f.trino()
	tr.PathKey = "s3cret-key"
	tr.Register(keyed)
	for _, p := range []string{"/v1/data/s3cret-key/trino/allow", "/v1/data/s3cret-key/trino/rowFilters", "/v1/data/s3cret-key/trino/columnMask"} {
		if post(keyed, p) != http.StatusOK {
			t.Fatalf("%s not served", p)
		}
	}
	for _, p := range []string{"/v1/data/trino/allow", "/v1/data/wrong/trino/allow", "/v1/data//trino/allow"} {
		if code := post(keyed, p); code == http.StatusOK {
			t.Fatalf("%s must not be served without the key (status %d)", p, code)
		}
	}
}

// ---- credential guard ----

const (
	apiBase = "/api/2.1/unity-catalog"
	creds   = `{"aws_temp_credentials":{"access_key_id":"AKIA-TEST","secret_access_key":"s3cr3t"}}`
)

type upstream struct {
	*httptest.Server
	hits []string
}

// fakeCatalog behaves like Unity Catalog where it matters: it vends credentials to
// whoever asks, and its Iceberg loadTable returns credentials whether or not the
// client sent the access-delegation header.
func fakeCatalog(t *testing.T) *upstream {
	t.Helper()
	up := &upstream{}
	tables := map[string]string{"orders": "id-orders", "pages": "id-pages", "candidates": "id-candidates", "ghost": "id-ghost"}
	schemaOf := map[string]string{"orders": "sales", "pages": "web", "candidates": "hr", "ghost": "web"}
	info := func(name string) map[string]any {
		return map[string]any{"name": name, "catalog_name": "main", "schema_name": schemaOf[name], "table_id": tables[name]}
	}
	writeJSON := func(w http.ResponseWriter, r *http.Request, v any) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			_ = json.NewEncoder(gz).Encode(v)
			_ = gz.Close()
			return
		}
		_ = json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+apiBase+"/tables/{name}", func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(r.PathValue("name"), ".")
		writeJSON(w, r, info(parts[len(parts)-1]))
	})
	mux.HandleFunc("GET "+apiBase+"/tables", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, r, map[string]any{"tables": []any{info("orders"), info("pages")}})
	})
	mux.HandleFunc("GET "+apiBase+"/volumes/{name}", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, r, map[string]any{"name": "pages", "catalog_name": "main", "schema_name": "web", "volume_id": "vol-pages"})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, creds)
	})
	up.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up.hits = append(up.hits, r.Method+" "+r.URL.Path)
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(up.Close)
	return up
}

func newGuard(t *testing.T) (*fixture, *upstream, *httptest.Server) {
	t.Helper()
	f := newFixture(t)
	f.authz.GatewayOnlyClass = "personal"
	up := fakeCatalog(t)
	u, _ := url.Parse(up.URL)
	srv := httptest.NewServer(NewGuard(u, f.authz, f.log))
	t.Cleanup(srv.Close)
	return f, up, srv
}

func do(t *testing.T, method, target, body string, hdr ...string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer user-token-123456789")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func leaked(body string) bool { return strings.Contains(body, "AKIA-TEST") }

// Scenario: Engine asks for credentials.
func TestGuardRefusesCredentialsForProtectedTables(t *testing.T) {
	f, _, srv := newGuard(t)
	api := srv.URL + apiBase
	tcreds := func(id string) (int, string) {
		return do(t, http.MethodPost, api+"/temporary-table-credentials", `{"table_id":"`+id+`","operation":"READ"}`)
	}
	// An id the guard has not seen is refused.
	if code, body := tcreds("id-pages"); code != http.StatusForbidden || leaked(body) {
		t.Fatalf("unknown id: %d %s", code, body)
	}
	// Looking tables up through the guard teaches it the ids (the fake answers gzip-encoded).
	for _, n := range []string{"main.sales.orders", "main.web.pages", "main.hr.candidates", "main.web.ghost"} {
		if code, _ := do(t, http.MethodGet, api+"/tables/"+n, ""); code != http.StatusOK {
			t.Fatalf("lookup of %s: %d", n, code)
		}
	}
	if code, body := tcreds("id-pages"); code != http.StatusOK || !leaked(body) {
		t.Fatalf("an unprotected table gets credentials: %d %s", code, body)
	}
	for id, why := range map[string]string{
		"id-orders":     "row filter sales-by-region",
		"id-candidates": "data class personal",
		"id-ghost":      "not registered",
	} {
		code, body := tcreds(id)
		if code != http.StatusForbidden || leaked(body) || !strings.Contains(body, why) || !strings.Contains(body, "PERMISSION_DENIED") {
			t.Fatalf("%s must be refused naming the reason %q: %d %s", id, why, code, body)
		}
	}
	if _, body := tcreds("id-orders"); !strings.Contains(body, "gateway") {
		t.Fatalf("the refusal must name the gateway: %s", body)
	}
	recs := f.records(t, audit.Filter{Action: "guard.refuse", Object: "main.sales.orders"})
	if len(recs) != 2 || recs[0].Decision != "deny" || !strings.HasPrefix(recs[0].Actor, "token-sha256:") || strings.Contains(recs[0].Actor, "123456789") {
		t.Fatalf("refusals are audited without any part of the token: %+v", recs)
	}
	if recs := f.records(t, audit.Filter{Action: "catalog.POST", Object: "main.web.pages"}); len(recs) != 1 || recs[0].Decision != "forward" {
		t.Fatalf("forwarded calls are audited: %+v", recs)
	}
}

func TestGuardLearnsFromListsAndVolumes(t *testing.T) {
	_, _, srv := newGuard(t)
	api := srv.URL + apiBase
	if code, _ := do(t, http.MethodGet, api+"/tables?catalog_name=main&schema_name=web", ""); code != http.StatusOK {
		t.Fatal("list")
	}
	if code, body := do(t, http.MethodPost, api+"/temporary-table-credentials", `{"table_id":"id-pages"}`); code != http.StatusOK || !leaked(body) {
		t.Fatalf("id learned from a list: %d", code)
	}
	if code, _ := do(t, http.MethodPost, api+"/temporary-volume-credentials", `{"volume_id":"vol-pages"}`); code != http.StatusForbidden {
		t.Fatal("unknown volume id must be refused")
	}
	_, _ = do(t, http.MethodGet, api+"/volumes/main.web.pages", "")
	if code, body := do(t, http.MethodPost, api+"/temporary-volume-credentials", `{"volume_id":"vol-pages"}`); code != http.StatusOK || !leaked(body) {
		t.Fatalf("volume id learned: %d", code)
	}
}

// Unity Catalog returns credentials on an Iceberg table load whether or not the client asks.
func TestGuardClosesIcebergForProtectedTables(t *testing.T) {
	_, up, srv := newGuard(t)
	ice := srv.URL + apiBase + "/iceberg/v1/catalogs/main/namespaces/"
	for _, path := range []string{"sales/tables/orders", "sales/tables/orders/credentials", "hr/tables/candidates", "sales/tables/orders/metrics", "web/tables/ghost"} {
		for _, hdr := range [][]string{nil, {"X-Iceberg-Access-Delegation", "vended-credentials"}} {
			code, body := do(t, http.MethodGet, ice+path, "", hdr...)
			if code != http.StatusForbidden || leaked(body) {
				t.Fatalf("GET %s (headers %v) must be refused: %d %s", path, hdr, code, body)
			}
		}
	}
	if code, body := do(t, http.MethodPost, ice+"sales/tables/orders", `{}`); code != http.StatusForbidden || leaked(body) {
		t.Fatal("a commit to a protected table must be refused")
	}
	if code, body := do(t, http.MethodGet, ice+"web/tables/pages", ""); code != http.StatusOK || !leaked(body) {
		t.Fatalf("an unprotected table loads: %d", code)
	}
	if code, _ := do(t, http.MethodGet, ice+"web/tables/pages/credentials", ""); code != http.StatusOK {
		t.Fatal("credentials of an unprotected table are vended")
	}
	if code, _ := do(t, http.MethodGet, ice+"sales/tables", ""); code != http.StatusOK {
		t.Fatal("listing tables is metadata and passes")
	}
	rename := srv.URL + apiBase + "/iceberg/v1/catalogs/main/tables/rename"
	if code, _ := do(t, http.MethodPost, rename, `{"source":{"namespace":["sales"],"name":"orders"},"destination":{"namespace":["web"],"name":"free"}}`); code != http.StatusForbidden {
		t.Fatal("renaming a protected table must be refused")
	}
	if code, _ := do(t, http.MethodPost, rename, `{"source":{"namespace":["web"],"name":"pages"},"destination":{"namespace":["web"],"name":"pages2"}}`); code != http.StatusOK {
		t.Fatal("renaming an unprotected table passes")
	}
	for _, h := range up.hits {
		if strings.Contains(h, "orders") || strings.Contains(h, "candidates") {
			t.Fatalf("a refused request reached the catalog: %s", h)
		}
	}
}

func TestGuardRefusesPathTricksAndUnknownCredentialEndpoints(t *testing.T) {
	_, up, srv := newGuard(t)
	_, _ = do(t, http.MethodGet, srv.URL+apiBase+"/tables/main.sales.orders", "")
	before := len(up.hits)
	body := `{"table_id":"id-orders","operation":"READ"}`
	for _, path := range []string{
		apiBase + "//temporary-table-credentials",
		apiBase + "/./temporary-table-credentials",
		apiBase + "/x/../temporary-table-credentials",
		apiBase + "/temporary-table-credentials;v=1",
		apiBase + "/temporary-table-credentials%3Bv=1",
		apiBase + "%2Ftemporary-table-credentials",
		apiBase + "/temporary-table-credentials%2F",
		apiBase + "/temporary-table-credentials/",
		apiBase + "/Temporary-Table-Credentials",
		apiBase + "/temporary-table-credentials-v2",
		apiBase + "/temporary-future-credentials",
		apiBase + "/temporary-path-credentials",
		apiBase + "/iceberg/v1/catalogs/main/namespaces/sales/tables/orders/",
		apiBase + "/iceberg/v1/catalogs/main/namespaces/sales/tables/orders%2Fcredentials",
		apiBase + "/iceberg/v1/catalogs/main/namespaces/sales/tables/%2e%2e/tables/orders",
		apiBase + `/iceberg/v1/catalogs/main/namespaces/sales/tables\orders`,
	} {
		for _, method := range []string{http.MethodPost, http.MethodGet} {
			code, resp := do(t, method, srv.URL+path, body)
			if code != http.StatusForbidden || leaked(resp) {
				t.Errorf("%s %s must be refused: %d %s", method, path, code, resp)
			}
		}
	}
	if len(up.hits) != before {
		t.Fatalf("refused requests reached the catalog: %v", up.hits[before:])
	}
}

func TestGuardModelPathAndOversizedBodies(t *testing.T) {
	f, _, srv := newGuard(t)
	api := srv.URL + apiBase
	model := func(name string) (int, string) {
		return do(t, http.MethodPost, api+"/temporary-model-version-credentials", `{"catalog_name":"main","schema_name":"ml","model_name":"`+name+`","version":1}`)
	}
	if code, body := model("scorer"); code != http.StatusOK || !leaked(body) {
		t.Fatalf("a public model gets credentials: %d", code)
	}
	if code, body := model("secret"); code != http.StatusForbidden || leaked(body) {
		t.Fatal("an unregistered model must be refused")
	}
	big := `{"table_id":"` + strings.Repeat("x", 2<<20) + `"}`
	for _, p := range []string{"/temporary-table-credentials", "/temporary-model-version-credentials", "/iceberg/v1/catalogs/main/tables/rename"} {
		if code, _ := do(t, http.MethodPost, api+p, big); code != http.StatusBadRequest {
			t.Fatalf("%s: oversized body must be rejected, got %d", p, code)
		}
	}
	// Path credentials only when explicitly allowed.
	u, _ := url.Parse(fakeCatalog(t).URL)
	g := NewGuard(u, f.authz, f.log)
	g.AllowPathCredentials = true
	open := httptest.NewServer(g)
	defer open.Close()
	if code, body := do(t, http.MethodPost, open.URL+apiBase+"/temporary-path-credentials", `{"url":"s3://b/p"}`); code != http.StatusOK || !leaked(body) {
		t.Fatalf("path credentials when allowed: %d", code)
	}
	// Other APIs pass through untouched.
	if code, _ := do(t, http.MethodGet, srv.URL+"/api/1.0/unity-control/users", ""); code != http.StatusOK {
		t.Fatal("the control API passes through")
	}
	if code, _ := do(t, http.MethodGet, api+"/credentials", ""); code != http.StatusOK {
		t.Fatal("storage credential definitions are not temporary credentials")
	}
}

// Scenario: Policy added later.
func TestPolicyAddedLaterStopsVending(t *testing.T) {
	f, _, srv := newGuard(t)
	api := srv.URL + apiBase
	_, _ = do(t, http.MethodGet, api+"/tables/main.web.pages", "")
	get := func() int {
		code, _ := do(t, http.MethodPost, api+"/temporary-table-credentials", `{"table_id":"id-pages"}`)
		return code
	}
	if get() != http.StatusOK {
		t.Fatal("readable directly before the policy")
	}
	src := `
version: 1
policies:
  - id: mask-titles
    match: {names: ["main.web.*"]}
    effect: row_filter
    row_filter: "published"
tests:
  - name: t
    principal: {id: x, kind: user}
    resource: {name: main.web.pages, data_class: public}
    expect: {allow: true, row_filters: ["published"]}
`
	if _, err := f.authz.Policies.Apply([]byte(src)); err != nil {
		t.Fatal(err)
	}
	if get() != http.StatusForbidden {
		t.Fatal("credential vending must stop at once when a policy is added")
	}
}

func TestGuardFailsClosed(t *testing.T) {
	f, up, srv := newGuard(t)
	api := srv.URL + apiBase
	_, _ = do(t, http.MethodGet, api+"/tables/main.web.pages", "")
	_ = f.log.Close()
	before := len(up.hits)
	if code, body := do(t, http.MethodPost, api+"/temporary-table-credentials", `{"table_id":"id-pages"}`); code != http.StatusServiceUnavailable || leaked(body) {
		t.Fatalf("without an audit record nothing is forwarded: %d", code)
	}
	if len(up.hits) != before {
		t.Fatal("the request reached the catalog without an audit record")
	}
	// An unreachable catalog is a clean 502.
	dead, _ := url.Parse("http://127.0.0.1:1")
	g := httptest.NewServer(NewGuard(dead, f.authz, nil))
	defer g.Close()
	if code, _ := do(t, http.MethodGet, g.URL+apiBase+"/catalogs", ""); code != http.StatusBadGateway {
		t.Fatalf("unreachable catalog: %d", code)
	}
}

func TestGuardBoundsItsMemory(t *testing.T) {
	g := NewGuard(&url.URL{Scheme: "http", Host: "x"}, nil, nil)
	for i := 0; i < 3; i++ {
		g.remember(map[string]any{"catalog_name": "c", "schema_name": "s", "name": "t", "table_id": string(rune('a' + i))})
	}
	g.remember(map[string]any{"name": "incomplete", "table_id": "zzz"})
	if len(g.ids) != 3 {
		t.Fatalf("ids = %v", g.ids)
	}
	if callerHint(httptest.NewRequest(http.MethodGet, "/", nil)) != "anonymous" {
		t.Fatal("a request without a token is anonymous")
	}
}

func TestMaskKeepsColumnType(t *testing.T) {
	for in, want := range map[string]string{
		"varchar(15)":                     "CAST(x AS varchar(15))",
		"timestamp(3) with time zone":     "CAST(x AS timestamp(3) with time zone)",
		"row(a varchar, b array(bigint))": "CAST(x AS row(a varchar, b array(bigint)))",
		"":                                "x",
		"varchar); drop table t--":        "x",
		"varchar' or '1'='1":              "x",
	} {
		if got := castTo("x", in); got != want {
			t.Errorf("castTo(%q) = %q, want %q", in, got, want)
		}
	}
}

// Two guards over one shared store, as two processes behind a load balancer: an object
// looked up through one may have its credentials asked for through the other.
func TestGuardsShareTheIdsTheyHaveSeen(t *testing.T) {
	f := newFixture(t)
	f.authz.GatewayOnlyClass = "personal"
	up := fakeCatalog(t)
	u, _ := url.Parse(up.URL)
	st := shared.Memory()
	start := func() (*Guard, string) {
		g := NewGuard(u, f.authz, f.log)
		g.Shared = st
		srv := httptest.NewServer(g)
		t.Cleanup(srv.Close)
		return g, srv.URL + apiBase
	}
	_, one := start()
	second, two := start()
	ask := `{"table_id":"id-pages","operation":"READ"}`
	if code, _ := do(t, http.MethodPost, two+"/temporary-table-credentials", ask); code != http.StatusForbidden {
		t.Fatalf("an id nobody has seen: %d", code)
	}
	if code, _ := do(t, http.MethodGet, one+"/tables?catalog_name=main&schema_name=web", ""); code != http.StatusOK {
		t.Fatal("list")
	}
	if code, body := do(t, http.MethodPost, two+"/temporary-table-credentials", ask); code != http.StatusOK || !leaked(body) {
		t.Fatalf("an id the other process has seen: %d", code)
	}
	// What the other process learned does not open what the rules close.
	if code, body := do(t, http.MethodPost, two+"/temporary-table-credentials", `{"table_id":"id-orders","operation":"READ"}`); code != http.StatusForbidden || leaked(body) {
		t.Fatalf("a protected table through the other process: %d", code)
	}
	// The second process now holds the id itself; a shared entry that is no object name is ignored.
	if second.ids["id-pages"].name == "" {
		t.Fatal("the id was not kept")
	}
	_ = st.Put(context.Background(), kindGuardID, "id-odd", "not a name", time.Now().Add(time.Hour))
	if code, _ := do(t, http.MethodPost, two+"/temporary-table-credentials", `{"table_id":"id-odd"}`); code != http.StatusForbidden {
		t.Fatalf("a malformed shared entry: %d", code)
	}
	// An id is told to the others once, not on every lookup.
	first := second.ids["id-pages"].told
	if code, _ := do(t, http.MethodGet, two+"/tables?catalog_name=main&schema_name=web", ""); code != http.StatusOK {
		t.Fatal("list")
	}
	if !second.ids["id-pages"].told.Equal(first) {
		t.Fatal("the id was shared again at once")
	}
}
