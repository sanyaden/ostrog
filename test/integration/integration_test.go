//go:build integration

// Package integration runs against the local stack in deploy/compose.yaml:
// real Unity Catalog on PostgreSQL, real Trino, and ostrog between them.
//
//	make up seed integration
package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var (
	apiURL   = env("OSTROG_API_URL", "http://127.0.0.1:8181")
	guardURL = env("OSTROG_GUARD_URL", "http://127.0.0.1:8082")
	mcpURL   = env("OSTROG_MCP_URL", "http://127.0.0.1:8090")
	trinoURL = env("TRINO_URL", "http://127.0.0.1:8081")
	admin    = os.Getenv("OSTROG_ADMIN_TOKEN")

	client = &http.Client{Timeout: 60 * time.Second}
)

const uc = "/api/2.1/unity-catalog"

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func TestMain(m *testing.M) {
	if admin == "" {
		fmt.Fprintln(os.Stderr, "integration: set OSTROG_ADMIN_TOKEN (see deploy/.env)")
		os.Exit(2)
	}
	if err := waitReady(3 * time.Minute); err != nil {
		fmt.Fprintln(os.Stderr, "integration:", err)
		os.Exit(2)
	}
	if err := seed(); err != nil {
		fmt.Fprintln(os.Stderr, "integration: seed:", err)
		os.Exit(2)
	}
	os.Exit(m.Run())
}

// ---- helpers ----

func do(method, url, bearer string, body any, hdr map[string]string) (int, []byte, error) {
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	case []byte:
		rd = bytes.NewReader(b)
	default:
		j, err := json.Marshal(b)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(j)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, url, rd)
	if err != nil {
		return 0, nil, err
	}
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(resp.Body)
	return resp.StatusCode, out, err
}

func call(t *testing.T, method, url, bearer string, body any) (int, map[string]any) {
	t.Helper()
	code, raw, err := do(method, url, bearer, body, nil)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	if len(out) == 0 {
		out["raw"] = string(raw)
	}
	return code, out
}

func waitReady(limit time.Duration) error {
	deadline := time.Now().Add(limit)
	var last string
	for time.Now().Before(deadline) {
		code, _, err := do(http.MethodGet, apiURL+"/readyz", "", nil, nil)
		if err == nil && code == http.StatusOK {
			if _, terr := trino("dave", "", "select 1"); terr == nil {
				return nil
			} else {
				last = "trino: " + terr.Error()
			}
		} else {
			last = fmt.Sprintf("ostrog readyz: %d %v", code, err)
		}
		time.Sleep(2 * time.Second)
	}
	return fmt.Errorf("the stack is not ready (%s); run \"make up\" first", last)
}

// seed creates the sample catalog through the credential guard and registers it. It is idempotent.
func seed() error {
	files, err := filepath.Glob(filepath.Join("..", "..", "deploy", "seed", "*.json"))
	if err != nil || len(files) == 0 {
		return fmt.Errorf("no seed files: %v", err)
	}
	sort.Strings(files)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		var s struct {
			Endpoint string          `json:"endpoint"`
			Body     json.RawMessage `json:"body"`
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		code, out, err := do(http.MethodPost, guardURL+uc+"/"+s.Endpoint, "", []byte(s.Body), nil)
		if err != nil {
			return err
		}
		if code != http.StatusOK && code != http.StatusCreated && !bytes.Contains(out, []byte("ALREADY_EXISTS")) {
			return fmt.Errorf("%s: HTTP %d: %s", f, code, out)
		}
	}
	code, out, err := do(http.MethodPost, apiURL+"/v1/catalog/discover", admin, nil, nil)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("discover: %d %s %v", code, out, err)
	}
	return nil
}

func token(t *testing.T, principal string) string {
	t.Helper()
	code, out := call(t, http.MethodPost, apiURL+"/v1/tokens", admin, map[string]string{"principal": principal})
	if code != http.StatusCreated {
		t.Fatalf("token for %s: %d %v", principal, code, out)
	}
	return out["token"].(string)
}

// trino runs a statement through Trino's client protocol as the given user.
func trino(user, agent, sql string) ([][]any, error) {
	hdr := map[string]string{"X-Trino-User": user, "X-Trino-Source": "ostrog-integration"}
	if agent != "" {
		hdr["X-Trino-Extra-Credential"] = "ostrog_agent=" + agent
	}
	code, raw, err := do(http.MethodPost, trinoURL+"/v1/statement", "", sql, hdr)
	var rows [][]any
	for {
		if err != nil {
			return nil, err
		}
		if code == http.StatusServiceUnavailable {
			time.Sleep(500 * time.Millisecond)
			code, raw, err = do(http.MethodPost, trinoURL+"/v1/statement", "", sql, hdr)
			continue
		}
		if code != http.StatusOK {
			return nil, fmt.Errorf("trino: HTTP %d: %s", code, raw)
		}
		var page struct {
			NextURI string  `json:"nextUri"`
			Data    [][]any `json:"data"`
			Error   *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, err
		}
		if page.Error != nil {
			return nil, fmt.Errorf("%s", page.Error.Message)
		}
		rows = append(rows, page.Data...)
		if page.NextURI == "" {
			return rows, nil
		}
		code, raw, err = do(http.MethodGet, page.NextURI, "", nil, hdr)
	}
}

func mustQuery(t *testing.T, user, agent, sql string) [][]any {
	t.Helper()
	rows, err := trino(user, agent, sql)
	if err != nil {
		t.Fatalf("%s as %s: %v", sql, user, err)
	}
	return rows
}

func mustDeny(t *testing.T, user, agent, sql string) {
	t.Helper()
	rows, err := trino(user, agent, sql)
	if err == nil {
		t.Fatalf("%s as %s (agent %q) must be denied, got %v", sql, user, agent, rows)
	}
	if !strings.Contains(err.Error(), "Access Denied") {
		t.Fatalf("%s as %s: expected an access denial, got: %v", sql, user, err)
	}
}

func auditRecords(t *testing.T, security, query string) []map[string]any {
	t.Helper()
	code, out := call(t, http.MethodGet, apiURL+"/v1/audit?"+query, security, nil)
	if code != http.StatusOK {
		t.Fatalf("audit query: %d %v", code, out)
	}
	var recs []map[string]any
	for _, r := range out["records"].([]any) {
		recs = append(recs, r.(map[string]any))
	}
	return recs
}

// ---- catalog and discovery ----

func TestDiscoveryRegistersCatalogTablesWithSchemaClass(t *testing.T) {
	want := map[string]bool{"main.hr.candidates": false, "main.finance.ledger": false, "main.web.pageviews": true}
	for name, mayVend := range want {
		code, out := call(t, http.MethodGet, apiURL+"/v1/credentials/check?object="+name, admin, nil)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %v", name, code, out)
		}
		if out["allowed"] != mayVend {
			t.Errorf("%s: allowed = %v, want %v (%v)", name, out["allowed"], mayVend, out)
		}
	}
	// Running discovery again changes nothing.
	code, out := call(t, http.MethodPost, apiURL+"/v1/catalog/discover", admin, nil)
	if code != http.StatusOK || out["registered"] != float64(0) {
		t.Fatalf("second discovery: %d %v", code, out)
	}
}

// ---- credential guard in front of the real Unity Catalog ----

func tableID(t *testing.T, name string) string {
	t.Helper()
	code, out := call(t, http.MethodGet, guardURL+uc+"/tables/"+name, "", nil)
	if code != http.StatusOK {
		t.Fatalf("get table %s through the guard: %d %v", name, code, out)
	}
	return out["table_id"].(string)
}

func TestGuardRefusesCredentialsForProtectedTables(t *testing.T) {
	for _, name := range []string{"main.hr.candidates", "main.finance.ledger"} {
		id := tableID(t, name)
		code, out := call(t, http.MethodPost, guardURL+uc+"/temporary-table-credentials", "", map[string]string{"table_id": id, "operation": "READ"})
		if code != http.StatusForbidden || out["error_code"] != "PERMISSION_DENIED" {
			t.Errorf("%s: credentials must be refused: %d %v", name, code, out)
		}
	}
	// A table id the guard has never seen is refused too: it cannot tell what it protects.
	code, out := call(t, http.MethodPost, guardURL+uc+"/temporary-table-credentials", "", map[string]string{"table_id": "00000000-0000-0000-0000-000000000000", "operation": "READ"})
	if code != http.StatusForbidden {
		t.Errorf("unknown table id: %d %v", code, out)
	}
}

func TestGuardForwardsCredentialsForPublicTables(t *testing.T) {
	id := tableID(t, "main.web.pageviews")
	code, out := call(t, http.MethodPost, guardURL+uc+"/temporary-table-credentials", "", map[string]string{"table_id": id, "operation": "READ"})
	// The answer comes from Unity Catalog itself, whatever it is; the guard must not be the one refusing.
	if code == http.StatusForbidden && strings.Contains(fmt.Sprint(out["message"]), "ostrog") {
		t.Fatalf("a public table must reach Unity Catalog: %d %v", code, out)
	}
}

func TestGuardClosesIcebergRoutesAndOddPaths(t *testing.T) {
	ice := guardURL + uc + "/iceberg/v1/catalogs/main/namespaces/hr/tables/candidates"
	for _, u := range []string{ice, ice + "/credentials"} {
		code, out := call(t, http.MethodGet, u, "", nil)
		if code != http.StatusForbidden {
			t.Errorf("GET %s must be refused: %d %v", u, code, out)
		}
	}
	for _, p := range []string{
		uc + "/tables/../temporary-table-credentials",
		uc + "//temporary-table-credentials",
		uc + "/temporary-path-credentials",
		uc + "/temporary-future-credentials",
	} {
		code, _, err := do(http.MethodPost, guardURL+p, "", `{"url":"s3://bucket/x","operation":"PATH_READ"}`, nil)
		if err != nil {
			t.Fatal(err)
		}
		if code != http.StatusForbidden && code != http.StatusBadRequest {
			t.Errorf("POST %s must be refused, got %d", p, code)
		}
	}
	// Renaming a protected table away from its policies is refused.
	code, out := call(t, http.MethodPost, guardURL+uc+"/iceberg/v1/catalogs/main/tables/rename", "",
		`{"source":{"namespace":["hr"],"name":"candidates"},"destination":{"namespace":["web"],"name":"c2"}}`)
	if code != http.StatusForbidden {
		t.Errorf("rename must be refused: %d %v", code, out)
	}
}

func TestGuardProxiesOrdinaryCatalogCalls(t *testing.T) {
	code, out := call(t, http.MethodGet, guardURL+uc+"/schemas?catalog_name=main", "", nil)
	if code != http.StatusOK {
		t.Fatalf("list schemas: %d %v", code, out)
	}
	names := map[string]bool{}
	for _, s := range out["schemas"].([]any) {
		names[s.(map[string]any)["name"].(string)] = true
	}
	for _, s := range []string{"hr", "web", "finance"} {
		if !names[s] {
			t.Errorf("schema %s is missing from %v", s, names)
		}
	}
}

// ---- governed reads through the real Trino ----

func TestTrinoRowFilterByAttribute(t *testing.T) {
	rows := mustQuery(t, "bob", "", "select mktsegment, count(*) from tpch.tiny.customer group by 1")
	if len(rows) != 1 || rows[0][0] != "BUILDING" {
		t.Fatalf("bob must see only his segment: %v", rows)
	}
	lead := mustQuery(t, "carol", "", "select count(distinct mktsegment) from tpch.tiny.customer")
	if lead[0][0] != float64(5) {
		t.Fatalf("a sales lead sees every segment: %v", lead)
	}
	// The filter holds inside joins and subqueries as well.
	joined := mustQuery(t, "bob", "", "select count(distinct c.mktsegment) from tpch.tiny.orders o join tpch.tiny.customer c on o.custkey = c.custkey")
	if joined[0][0] != float64(1) {
		t.Fatalf("the row filter must hold in a join: %v", joined)
	}
}

func TestTrinoColumnMasks(t *testing.T) {
	rows := mustQuery(t, "bob", "", "select phone, address from tpch.tiny.customer limit 20")
	for _, r := range rows {
		phone, address := r[0].(string), r[1].(string)
		if !strings.HasSuffix(phone, "-***-***-****") {
			t.Fatalf("phone must be masked for bob: %q", phone)
		}
		if address == "(hidden)" {
			t.Fatalf("a person sees addresses: %q", address)
		}
	}
	// The mask cannot be dodged by filtering on the clear value.
	leak := mustQuery(t, "bob", "", "select count(*) from tpch.tiny.customer where phone like '%-%-%-%' and phone not like '%*%'")
	if leak[0][0] != float64(0) {
		t.Fatalf("the predicate must see the masked value: %v", leak)
	}
	clear := mustQuery(t, "carol", "", "select phone from tpch.tiny.customer limit 5")
	for _, r := range clear {
		if strings.Contains(r[0].(string), "*") {
			t.Fatalf("a sales lead sees clear phones: %v", r)
		}
	}
}

func TestTrinoDenials(t *testing.T) {
	// dave is staff: reference data only.
	if n := mustQuery(t, "dave", "", "select count(*) from tpch.tiny.nation"); n[0][0] != float64(25) {
		t.Fatalf("nation count: %v", n)
	}
	mustDeny(t, "dave", "", "select count(*) from tpch.tiny.customer")
	// Somebody the directory does not know gets nothing at all.
	mustDeny(t, "mallory", "", "select 1")
	// A table nobody registered is closed by default.
	mustDeny(t, "bob", "", "select count(*) from tpch.tiny.lineitem")
	// So is a schema of the same catalog that holds the same data under another name.
	mustDeny(t, "bob", "", "select count(*) from tpch.sf1.customer")
	// Catalogs that are not mapped are invisible and closed.
	mustDeny(t, "bob", "", "select * from system.runtime.nodes")
	mustDeny(t, "bob", "", "create table memory.default.copy as select * from tpch.tiny.nation")
	cats := mustQuery(t, "bob", "", "show catalogs")
	for _, c := range cats {
		if c[0] != "tpch" && c[0] != "lake" {
			t.Fatalf("unmapped catalog is visible: %v", cats)
		}
	}
	// Reads are all the gateway offers.
	mustDeny(t, "carol", "", "delete from tpch.tiny.customer")
}

func TestTrinoAgentGetsTheIntersection(t *testing.T) {
	rows := mustQuery(t, "bob", "research-agent", "select mktsegment, phone, address from tpch.tiny.customer limit 20")
	for _, r := range rows {
		if r[0] != "BUILDING" || !strings.HasSuffix(r[1].(string), "-***-***-****") || r[2] != "(hidden)" {
			t.Fatalf("an agent sees its user's rows with phones masked and addresses hidden: %v", r)
		}
	}
	// The agent has no grant on orders although bob has; dave has none on customers although the agent has.
	mustDeny(t, "bob", "research-agent", "select count(*) from tpch.tiny.orders")
	mustDeny(t, "dave", "research-agent", "select count(*) from tpch.tiny.customer")
	// An agent nobody registered cannot borrow a user's access.
	mustDeny(t, "bob", "ghost-agent", "select count(*) from tpch.tiny.nation")
}

func TestTrinoSeesUnityCatalogThroughIcebergREST(t *testing.T) {
	rows := mustQuery(t, "rita", "", "show schemas from lake")
	got := map[string]bool{}
	for _, r := range rows {
		got[r[0].(string)] = true
	}
	if !got["hr"] {
		t.Fatalf("recruiting must see the hr schema of Unity Catalog: %v", rows)
	}
	if got["finance"] {
		t.Fatalf("recruiting holds nothing in finance and must not see it: %v", rows)
	}
}

// ---- MCP for agents ----

type headers map[string]string

func (h headers) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, v := range h {
		r.Header.Set(k, v)
	}
	return http.DefaultTransport.RoundTrip(r)
}

func mcpSession(t *testing.T, user, agent string) (*mcp.ClientSession, error) {
	t.Helper()
	h := headers{"X-Ostrog-Session": "integration"}
	if user != "" {
		h["Authorization"] = "Bearer " + user
	}
	if agent != "" {
		h["X-Ostrog-Agent-Token"] = agent
	}
	tr := &mcp.StreamableClientTransport{Endpoint: mcpURL, HTTPClient: &http.Client{Transport: h, Timeout: 60 * time.Second}, MaxRetries: -1, DisableStandaloneSSE: true}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "integration", Version: "0"}, nil).Connect(context.Background(), tr, nil)
	if err == nil {
		t.Cleanup(func() { _ = cs.Close() })
	}
	return cs, err
}

func tool(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (map[string]any, bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return map[string]any{"error": err.Error()}, true
	}
	out := map[string]any{}
	if res.StructuredContent != nil {
		raw, _ := json.Marshal(res.StructuredContent)
		_ = json.Unmarshal(raw, &out)
	}
	if len(out) == 0 {
		for _, c := range res.Content {
			if tc, ok := c.(*mcp.TextContent); ok {
				if json.Unmarshal([]byte(tc.Text), &out) != nil {
					out["error"] = tc.Text
				}
			}
		}
	}
	return out, res.IsError
}

func TestMCPAgentWorksUnderPolicies(t *testing.T) {
	bob, agent := token(t, "user:bob"), token(t, "sp:research-agent")
	cs, err := mcpSession(t, bob, agent)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	list, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range list.Tools {
		names = append(names, tl.Name)
	}
	sort.Strings(names)
	if strings.Join(names, ",") != "get_asset,query,search_assets" {
		t.Fatalf("the agent gets exactly the tools configured for it: %v", names)
	}

	found, isErr := tool(t, cs, "search_assets", map[string]any{"query": "customer"})
	if isErr || !strings.Contains(fmt.Sprint(found), "tpch.tiny.customer") {
		t.Fatalf("search: %v", found)
	}
	if strings.Contains(fmt.Sprint(found), "candidates") || strings.Contains(fmt.Sprint(found), "ledger") {
		t.Fatalf("search must not reveal objects the pair cannot browse: %v", found)
	}
	hidden, isErr := tool(t, cs, "get_asset", map[string]any{"name": "main.hr.candidates"})
	if !isErr {
		t.Fatalf("an asset the pair may not see must look absent: %v", hidden)
	}

	res, isErr := tool(t, cs, "query", map[string]any{"sql": "select mktsegment, phone, address from tpch.tiny.customer", "max_rows": 50})
	if isErr {
		t.Fatalf("query: %v", res)
	}
	rows := res["rows"].([]any)
	if len(rows) != 50 || res["truncated"] != true {
		t.Fatalf("max_rows must cap the result: %d rows, truncated=%v", len(rows), res["truncated"])
	}
	for _, r := range rows {
		row := r.([]any)
		if row[0] != "BUILDING" || !strings.HasSuffix(row[1].(string), "-***-***-****") || row[2] != "(hidden)" {
			t.Fatalf("the agent's query must be filtered and masked: %v", row)
		}
	}
	if out, isErr := tool(t, cs, "query", map[string]any{"sql": "select count(*) from tpch.tiny.orders"}); !isErr {
		t.Fatalf("the agent has no grant on orders: %v", out)
	}
	if out, isErr := tool(t, cs, "get_lineage", map[string]any{"name": "tpch.tiny.customer"}); !isErr {
		t.Fatalf("a tool that is not enabled for the agent must be refused: %v", out)
	}

	// Everything above is on record, by agent and by user.
	alice := token(t, "user:alice")
	recs := auditRecords(t, alice, "actor=sp:research-agent&on_behalf_of=user:bob&limit=200")
	seen := map[string]bool{}
	for _, r := range recs {
		seen[fmt.Sprint(r["action"])+"/"+fmt.Sprint(r["decision"])] = true
	}
	for _, want := range []string{"mcp.search_assets/allow", "mcp.query/allow", "mcp.refused_tool/deny"} {
		if !seen[want] {
			t.Errorf("audit lacks %s; have %v", want, seen)
		}
	}
}

func TestMCPRefusesCallersWithoutBothTokens(t *testing.T) {
	bob, agent, dave := token(t, "user:bob"), token(t, "sp:research-agent"), token(t, "user:dave")
	for name, pair := range map[string][2]string{
		"no tokens":           {"", ""},
		"user only":           {bob, ""},
		"agent only":          {"", agent},
		"made-up tokens":      {"not-a-token", "not-a-token"},
		"user token as agent": {bob, dave},
		"agent token as user": {agent, agent},
		"admin token as user": {admin, agent},
		"tokens swapped":      {agent, bob},
	} {
		if _, err := mcpSession(t, pair[0], pair[1]); err == nil {
			t.Errorf("%s: the connection must be refused", name)
		}
	}
}

// ---- audit ----

func TestAuditIsCompleteReadableBySecurityOnlyAndIntact(t *testing.T) {
	marker := fmt.Sprintf("select count(*) /* audit-%d */ from tpch.tiny.customer", time.Now().UnixNano())
	mustDeny(t, "dave", "", marker)

	alice, bob := token(t, "user:alice"), token(t, "user:bob")
	recs := auditRecords(t, alice, "actor=user:dave&decision=deny&object=tpch.tiny.customer&limit=50")
	if len(recs) == 0 {
		t.Fatal("the denial must be on record")
	}
	last := recs[len(recs)-1]
	if last["actor"] != "user:dave" || last["object"] != "tpch.tiny.customer" || last["decision"] != "deny" {
		t.Fatalf("record: %v", last)
	}

	// Guard refusals are on record too.
	id := tableID(t, "main.hr.candidates")
	call(t, http.MethodPost, guardURL+uc+"/temporary-table-credentials", "", map[string]string{"table_id": id, "operation": "READ"})
	if g := auditRecords(t, alice, "action=guard.refuse&object=main.hr.candidates&limit=5"); len(g) == 0 {
		t.Fatal("the guard's refusal must be on record")
	}

	// Only the security group reads the log: not other users, not the admin token, not anonymous callers.
	for name, tok := range map[string]string{"bob": bob, "admin": admin, "anonymous": ""} {
		if code, out := call(t, http.MethodGet, apiURL+"/v1/audit?limit=1", tok, nil); code != http.StatusForbidden && code != http.StatusUnauthorized {
			t.Errorf("%s must not read the audit log: %d %v", name, code, out)
		}
	}
	// Nobody changes it.
	for _, m := range []string{http.MethodPut, http.MethodDelete, http.MethodPatch} {
		if code, _ := call(t, m, apiURL+"/v1/audit/1", alice, `{}`); code != http.StatusMethodNotAllowed {
			t.Errorf("%s on a record: %d", m, code)
		}
	}
	if tries := auditRecords(t, alice, "action=audit.modify_attempt&limit=5"); len(tries) == 0 {
		t.Error("attempts to change the log must be on record")
	}

	code, out := call(t, http.MethodGet, apiURL+"/v1/audit/verify", alice, nil)
	if code != http.StatusOK || out["intact"] != true {
		t.Fatalf("the hash chain must verify: %d %v", code, out)
	}
}

// ---- admin API ----

func TestDecisionExplainsItself(t *testing.T) {
	code, out := call(t, http.MethodPost, apiURL+"/v1/decisions", admin, map[string]any{"principal": "user:bob", "object": "tpch.tiny.customer"})
	if code != http.StatusOK || out["allow"] != true {
		t.Fatalf("bob on customer: %d %v", code, out)
	}
	if !strings.Contains(fmt.Sprint(out["row_filters"]), "mktsegment = 'BUILDING'") {
		t.Errorf("the decision must carry the row filter: %v", out)
	}
	code, out = call(t, http.MethodPost, apiURL+"/v1/decisions", admin, map[string]any{"principal": "user:dave", "object": "main.hr.candidates"})
	if code != http.StatusOK || out["allow"] != false {
		t.Fatalf("dave on candidates: %d %v", code, out)
	}
	if code, _ := call(t, http.MethodPost, apiURL+"/v1/decisions", "wrong-token", map[string]any{"principal": "user:bob", "object": "tpch.tiny.customer"}); code != http.StatusUnauthorized && code != http.StatusForbidden {
		t.Errorf("the admin API must refuse a wrong token: %d", code)
	}
}

func TestPolicyFilesAreValidatedBeforeTheyApply(t *testing.T) {
	bad := "version: 1\npolicies:\n  - id: open-everything\n    match: {data_classes: [personal]}\n    effect: row_filter\n    row_filter: \"1=1; drop table x\"\ntests: []\n"
	code, out := call(t, http.MethodPost, apiURL+"/v1/policies/validate", admin, bad)
	if code == http.StatusOK && out["valid"] == true {
		t.Fatalf("a policy file without tests must be rejected: %v", out)
	}
	code, out = call(t, http.MethodPost, apiURL+"/v1/policies/reload", admin, nil)
	if code != http.StatusOK {
		t.Fatalf("reloading the current file: %d %v", code, out)
	}
}

func TestTokensAreIssuedOnlyForKnownActivePrincipals(t *testing.T) {
	for _, p := range []string{"user:nobody", "group:staff", "bob", "sp:ghost"} {
		if code, out := call(t, http.MethodPost, apiURL+"/v1/tokens", admin, map[string]string{"principal": p}); code == http.StatusCreated {
			t.Errorf("%s must not get a token: %v", p, out)
		}
	}
	if code, _ := call(t, http.MethodPost, apiURL+"/v1/tokens", "", map[string]string{"principal": "user:bob"}); code == http.StatusCreated {
		t.Error("tokens are issued only to the administrator")
	}
}

// ---- operations: metrics and the shared audit log ----

func TestAuditLogLivesInPostgres(t *testing.T) {
	code, out := call(t, http.MethodGet, apiURL+"/readyz", "", nil)
	if code != http.StatusOK || out["audit"] != env("OSTROG_EXPECT_AUDIT", "postgres") {
		t.Fatalf("the stack keeps its audit log in PostgreSQL: %d %v", code, out)
	}
}

func TestMetricsDescribeTheServiceAndNameNobody(t *testing.T) {
	mustQuery(t, "bob", "", "select count(*) from tpch.tiny.customer")
	mustDeny(t, "dave", "", "select count(*) from tpch.tiny.customer")
	code, raw, err := do(http.MethodGet, apiURL+"/metrics", "", nil, nil)
	if err != nil || code != http.StatusOK {
		t.Fatalf("metrics: %d %v", code, err)
	}
	text := string(raw)
	for _, want := range []string{
		`ostrog_audit_backend{backend="postgres"} 1`,
		`ostrog_audit_records_total{component="gateway",decision="allow"}`,
		`ostrog_audit_records_total{component="gateway",decision="deny"}`,
		`ostrog_audit_append_errors_total{reason="failed"} 0`,
		`ostrog_audit_append_duration_seconds_count`,
		`ostrog_http_requests_total{listener="api",code="2xx"}`,
		`ostrog_http_requests_total{listener="guard",`,
		`ostrog_operations_total{operation="catalog_discovery",result="ok"}`,
		`ostrog_registered_objects`,
		`ostrog_build_info{version=`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	for _, name := range []string{"bob", "dave", "alice", "customer", "candidates"} {
		if strings.Contains(text, name) {
			t.Errorf("metrics must not name users or objects, found %q", name)
		}
	}
}
