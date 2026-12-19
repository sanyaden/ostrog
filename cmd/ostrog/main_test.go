package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/testenv"
)

func runCmd(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestUsageAndVersion(t *testing.T) {
	if code, _, errs := runCmd(); code != 2 || !strings.Contains(errs, "Usage:") {
		t.Fatalf("no arguments: %d %q", code, errs)
	}
	if code, _, errs := runCmd("frobnicate"); code != 2 || !strings.Contains(errs, "Usage:") {
		t.Fatalf("unknown command: %d %q", code, errs)
	}
	if code, out, _ := runCmd("version"); code != 0 || strings.TrimSpace(out) != version {
		t.Fatalf("version: %d %q", code, out)
	}
	for _, cmd := range []string{"serve", "mcp-stdio", "validate-policies", "validate-config", "audit-verify", "healthcheck"} {
		if code, _, _ := runCmd(cmd, "-no-such-flag"); code != 1 {
			t.Errorf("%s with an unknown flag: exit %d", cmd, code)
		}
	}
}

func TestValidatePolicies(t *testing.T) {
	if code, out, errs := runCmd("validate-policies", "../../examples/policies.yaml"); code != 0 || !strings.HasPrefix(out, "ok: 5 policies") {
		t.Fatalf("example policies: %d %q %q", code, out, errs)
	}
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	_ = os.WriteFile(bad, []byte("version: 1\npolicies: [{id: a, effect: deny}]\n"), 0o600)
	if code, _, errs := runCmd("validate-policies", bad); code != 1 || !strings.Contains(errs, "test cases") {
		t.Fatalf("a policy file without tests: %d %q", code, errs)
	}
	custom := filepath.Join(t.TempDir(), "custom.yaml")
	_ = os.WriteFile(custom, []byte("version: 1\npolicies: [{id: a, effect: deny, match: {data_classes: [high]}}]\ntests: [{name: t, resource: {name: a.b.c, data_class: high}, expect: {allow: false}}]\n"), 0o600)
	if code, _, errs := runCmd("validate-policies", "-classes", "low,high", custom); code != 0 {
		t.Fatalf("custom classes: %d %q", code, errs)
	}
	if code, _, _ := runCmd("validate-policies", custom); code != 1 {
		t.Fatal("a class outside the default ladder must fail")
	}
	if code, _, _ := runCmd("validate-policies", "-classes", "a,a", custom); code != 1 {
		t.Fatal("a broken ladder must fail")
	}
	if code, _, _ := runCmd("validate-policies"); code != 1 {
		t.Fatal("no file given")
	}
	if code, _, _ := runCmd("validate-policies", filepath.Join(t.TempDir(), "missing.yaml")); code != 1 {
		t.Fatal("missing file")
	}
}

func TestValidateConfig(t *testing.T) {
	cfg := testenv.Examples(t, "../..")
	if code, out, errs := runCmd("validate-config", "-config", cfg); code != 0 || !strings.Contains(out, "5 objects, 5 policies") {
		t.Fatalf("example configuration: %d %q %q", code, out, errs)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(cfg), "ostrog-audit.db")); err == nil {
		t.Fatal("validating a configuration must not create the audit database")
	}
	testenv.Edit(t, cfg, "grants.yaml", `grantee: "group:sales"`, "grantee: sales")
	if code, _, errs := runCmd("validate-config", "-config", cfg); code != 1 || !strings.Contains(errs, "grants") {
		t.Fatalf("a broken grants file: %d %q", code, errs)
	}
	if code, _, _ := runCmd("validate-config", "-config", filepath.Join(t.TempDir(), "missing.yaml")); code != 1 {
		t.Fatal("missing configuration")
	}
}

func TestAuditVerify(t *testing.T) {
	db := filepath.Join(t.TempDir(), "audit.db")
	if code, _, _ := runCmd("audit-verify", "-db", db); code != 1 {
		t.Fatal("verifying a log that does not exist must fail, not create it")
	}
	l, err := audit.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		_ = l.Write(context.Background(), audit.Record{Actor: "user:a", Action: "read"})
	}
	_ = l.Close()
	if code, out, errs := runCmd("audit-verify", "-db", db); code != 0 || !strings.Contains(out, "intact, 3 records, head ") {
		t.Fatalf("intact log: %d %q %q", code, out, errs)
	}
	l, _ = audit.Open(db)
	for _, stmt := range []string{"DROP TRIGGER audit_no_update", "UPDATE audit SET actor = 'user:b' WHERE seq = 2"} {
		if _, err := l.DB().Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	_ = l.Close()
	if code, _, errs := runCmd("audit-verify", "-db", db); code != 1 || !strings.Contains(errs, "broken at record 2") {
		t.Fatalf("tampered log: %d %q", code, errs)
	}
}

func TestHealthcheck(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer ok.Close()
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer down.Close()
	if code, _, errs := runCmd("healthcheck", "-url", ok.URL); code != 0 {
		t.Fatalf("healthy: %d %q", code, errs)
	}
	if code, _, _ := runCmd("healthcheck", "-url", down.URL); code != 1 {
		t.Fatal("not ready must fail")
	}
	down.Close()
	if code, _, _ := runCmd("healthcheck", "-url", down.URL); code != 1 {
		t.Fatal("unreachable must fail")
	}
	for _, bad := range []string{"file:///etc/passwd", "not a url", "ftp://x"} {
		if code, _, _ := runCmd("healthcheck", "-url", bad); code != 1 {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestServeRefusesUnsafeStartup(t *testing.T) {
	t.Setenv("OSTROG_ADMIN_TOKEN", "short")
	t.Setenv("OSTROG_OPA_PATH_KEY", "0123456789abcdef01234567")
	cfg := testenv.Examples(t, "../..")
	if code, _, errs := runCmd("serve", "-config", cfg); code != 1 || !strings.Contains(errs, "at least 24 characters") {
		t.Fatalf("a short admin token must stop startup: %d %q", code, errs)
	}
	t.Setenv("OSTROG_ADMIN_TOKEN", "0123456789abcdef01234567")
	t.Setenv("OSTROG_OPA_PATH_KEY", "")
	if code, _, errs := runCmd("serve", "-config", cfg); code != 1 || !strings.Contains(errs, "OSTROG_OPA_PATH_KEY is empty") {
		t.Fatalf("a named but empty key must stop startup: %d %q", code, errs)
	}
	t.Setenv("OSTROG_OPA_PATH_KEY", "0123456789abcdef01234567")
	t.Setenv("OSTROG_TEST_METRICS_TOKEN", "short")
	withMetricsToken := testenv.Examples(t, "../..", "admin_token_env: OSTROG_ADMIN_TOKEN", "admin_token_env: OSTROG_ADMIN_TOKEN\nmetrics_token_env: OSTROG_TEST_METRICS_TOKEN")
	if code, _, errs := runCmd("serve", "-config", withMetricsToken); code != 1 || !strings.Contains(errs, "metrics_token_env") {
		t.Fatalf("a short metrics token must stop startup: %d %q", code, errs)
	}
	t.Setenv("OSTROG_TEST_AUDIT_DSN", "postgres://ostrog:pw@127.0.0.1:1/audit")
	if code, _, errs := runCmd("serve", "-config", cfg, "-audit-db", "x.db", "-audit-postgres-dsn-env", "OSTROG_TEST_AUDIT_DSN"); code != 1 || !strings.Contains(errs, "cannot be used as well") {
		t.Fatalf("two places for the audit log must be refused: %d %q", code, errs)
	}
	if code, _, _ := runCmd("serve", "-config", filepath.Join(t.TempDir(), "missing.yaml")); code != 1 {
		t.Fatal("missing configuration")
	}
	if code, _, errs := runCmd("mcp-stdio", "-config", cfg); code != 1 || !strings.Contains(errs, "-agent and -user") {
		t.Fatalf("mcp-stdio without identities: %d %q", code, errs)
	}
	if code, _, errs := runCmd("mcp-stdio", "-config", cfg, "-agent", "ghost", "-user", "bob"); code != 1 || !strings.Contains(errs, "unknown service principal") {
		t.Fatalf("mcp-stdio with an unknown agent: %d %q", code, errs)
	}
	if code, _, errs := runCmd("mcp-stdio", "-config", cfg, "-agent", "research-agent", "-user", "ghost"); code != 1 || !strings.Contains(errs, "unknown user") {
		t.Fatalf("mcp-stdio with an unknown user: %d %q", code, errs)
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

type headers map[string]string

func (h headers) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, v := range h {
		r.Header.Set(k, v)
	}
	return http.DefaultTransport.RoundTrip(r)
}

func httpJSON(t *testing.T, method, url, token, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

// The whole binary, started the way an operator starts it: API, credential guard and MCP
// on real ports, a stand-in for Unity Catalog and one for Trino behind them.
func TestServeEndToEnd(t *testing.T) {
	const admin, opaKey = "admin-token-0123456789abcdef", "opa-path-key-0123456789abcdef"
	t.Setenv("OSTROG_ADMIN_TOKEN", admin)
	t.Setenv("OSTROG_OPA_PATH_KEY", opaKey)

	uc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		const api = "/api/2.1/unity-catalog"
		switch {
		case r.URL.Path == api+"/schemas":
			_, _ = io.WriteString(w, `{"schemas":[{"name":"web"},{"name":"hr"}]}`)
		case r.URL.Path == api+"/tables":
			s := r.URL.Query().Get("schema_name")
			name := map[string]string{"web": "pages", "hr": "candidates"}[s]
			_, _ = fmt.Fprintf(w, `{"tables":[{"name":%q,"catalog_name":"main","schema_name":%q,"table_id":"id-%s"}]}`, name, s, name)
		case strings.HasPrefix(r.URL.Path, api+"/tables/"):
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, api+"/tables/"), ".")
			_, _ = fmt.Fprintf(w, `{"name":%q,"catalog_name":"main","schema_name":%q,"table_id":"id-%s","columns":[{"name":"c","type_name":"STRING"}]}`, parts[2], parts[1], parts[2])
		default:
			_, _ = io.WriteString(w, `{"aws_temp_credentials":{"access_key_id":"AKIA-TEST"}}`)
		}
	}))
	defer uc.Close()
	var apiAddr string
	trino := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A stand-in for Trino: ask ostrog, as Trino's access control would, then answer.
		user, agent := r.Header.Get("X-Trino-User"), strings.TrimPrefix(r.Header.Get("X-Trino-Extra-Credential"), "ostrog_agent=")
		ask := fmt.Sprintf(`{"input":{"context":{"identity":{"user":%q,"extraCredentials":{"ostrog_agent":%q}},"queryId":"q-e2e"},"action":{"operation":"SelectFromColumns","resource":{"table":{"catalogName":"tpch","schemaName":"tiny","tableName":"customer","columns":["name"]}}}}}`, user, agent)
		resp, err := http.Post("http://"+apiAddr+"/v1/data/"+opaKey+"/trino/allow", "application/json", strings.NewReader(ask))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		var d struct{ Result bool }
		_ = json.NewDecoder(resp.Body).Decode(&d)
		if !d.Result {
			_, _ = io.WriteString(w, `{"error":{"message":"Access Denied: Cannot select from table tpch.tiny.customer"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"columns":[{"name":"name"}],"data":[["Customer#000000001"]]}`)
	}))
	defer trino.Close()

	apiAddr = freeAddr(t)
	guardAddr, mcpAddr := freeAddr(t), freeAddr(t)
	cfg := testenv.Examples(t, "../..",
		`listen: ":8181"`, `listen: "`+apiAddr+`"`,
		`guard_listen: ":8082"`, `guard_listen: "`+guardAddr+`"`,
		`mcp_listen: ":8090"`, `mcp_listen: "`+mcpAddr+`"`,
		"url: http://unitycatalog:8080", "url: "+uc.URL,
		"url: http://trino:8080", "url: "+trino.URL)
	auditDB := filepath.Join(t.TempDir(), "audit.db")

	done := make(chan int, 1)
	go func() {
		code, _, _ := runCmd("serve", "-config", cfg, "-audit-db", auditDB)
		done <- code
	}()
	base := "http://" + apiAddr
	deadline := time.Now().Add(10 * time.Second)
	for {
		if code, _, _ := runCmd("healthcheck", "-url", base+"/readyz"); code == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the service did not become ready")
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Discovery ran at startup: the catalog's tables are registered with their schema's class.
	if code, out := httpJSON(t, "GET", base+"/v1/credentials/check?object=main.web.pages", admin, ""); code != 200 || out["allowed"] != true {
		t.Fatalf("discovered public table: %d %v", code, out)
	}
	if _, out := httpJSON(t, "GET", base+"/v1/credentials/check?object=main.hr.candidates", admin, ""); out["allowed"] != false {
		t.Fatalf("discovered personal table must be gateway-only: %v", out)
	}

	// The guard forwards for the public table and refuses for the personal one.
	guard := "http://" + guardAddr + "/api/2.1/unity-catalog"
	for _, n := range []string{"main.web.pages", "main.hr.candidates"} {
		if code, _ := httpJSON(t, "GET", guard+"/tables/"+n, "uc-user-token", ""); code != 200 {
			t.Fatalf("lookup of %s through the guard: %d", n, code)
		}
	}
	if code, out := httpJSON(t, "POST", guard+"/temporary-table-credentials", "uc-user-token", `{"table_id":"id-pages","operation":"READ"}`); code != 200 || out["aws_temp_credentials"] == nil {
		t.Fatalf("credentials for the public table: %d %v", code, out)
	}
	if code, out := httpJSON(t, "POST", guard+"/temporary-table-credentials", "uc-user-token", `{"table_id":"id-candidates","operation":"READ"}`); code != 403 || out["aws_temp_credentials"] != nil {
		t.Fatalf("credentials for the personal table must be refused: %d %v", code, out)
	}
	if code, _ := httpJSON(t, "GET", guard+"/iceberg/v1/catalogs/main/namespaces/hr/tables/candidates", "uc-user-token", ""); code != 403 {
		t.Fatalf("the Iceberg route to the personal table must be closed: %d", code)
	}

	// Tokens, then MCP: an agent acting for a user.
	token := func(ref string) string {
		code, out := httpJSON(t, "POST", base+"/v1/tokens", admin, `{"principal":"`+ref+`"}`)
		if code != 201 {
			t.Fatalf("token for %s: %d %v", ref, code, out)
		}
		return out["token"].(string)
	}
	session := func(userTok string) *mcp.ClientSession {
		tr := &mcp.StreamableClientTransport{Endpoint: "http://" + mcpAddr, MaxRetries: -1, DisableStandaloneSSE: true,
			HTTPClient: &http.Client{Transport: headers{"Authorization": "Bearer " + userTok, "X-Ostrog-Agent-Token": token("sp:research-agent"), "X-Ostrog-Session": "e2e-session"}}}
		cs, err := mcp.NewClient(&mcp.Implementation{Name: "e2e", Version: "0"}, nil).Connect(context.Background(), tr, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cs.Close() })
		return cs
	}
	call := func(cs *mcp.ClientSession, tool string, args map[string]any) (string, bool) {
		res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil {
			return err.Error(), true
		}
		b, _ := json.Marshal(res.StructuredContent)
		if res.IsError && len(res.Content) > 0 {
			if tc, ok := res.Content[0].(*mcp.TextContent); ok {
				return tc.Text, true
			}
		}
		return string(b), res.IsError
	}
	bob := session(token("user:bob"))
	tools, err := bob.ListTools(context.Background(), nil)
	if err != nil || len(tools.Tools) != 3 {
		t.Fatalf("tools: %v %v", tools, err)
	}
	if out, isErr := call(bob, "search_assets", map[string]any{"query": "customer"}); isErr || !strings.Contains(out, "tpch.tiny.customer") || strings.Contains(out, "supplier") {
		t.Fatalf("search as bob: %s", out)
	}
	if out, isErr := call(bob, "query", map[string]any{"sql": "select name from tpch.tiny.customer"}); isErr || !strings.Contains(out, "Customer#000000001") {
		t.Fatalf("query as bob: %s", out)
	}
	dave := session(token("user:dave"))
	if out, isErr := call(dave, "query", map[string]any{"sql": "select name from tpch.tiny.customer"}); !isErr || !strings.Contains(out, "Access Denied") {
		t.Fatalf("query as dave must be denied by the gateway: %s", out)
	}
	if out, isErr := call(bob, "get_lineage", map[string]any{"name": "tpch.tiny.customer"}); !isErr {
		t.Fatalf("a tool that is not enabled for the agent: %s", out)
	}

	// Security reads the trail of the session; nobody else does.
	alice := token("user:alice")
	code, out := httpJSON(t, "GET", base+"/v1/audit?request_id=e2e-session", alice, "")
	if code != 200 {
		t.Fatalf("audit: %d %v", code, out)
	}
	var actions []string
	for _, r := range out["records"].([]any) {
		actions = append(actions, r.(map[string]any)["action"].(string))
	}
	if strings.Join(actions, ",") != "mcp.search_assets,mcp.query,mcp.query,mcp.refused_tool" {
		t.Fatalf("the session's calls in order: %v", actions)
	}
	if code, _ := httpJSON(t, "GET", base+"/v1/audit", admin, ""); code != 401 {
		t.Fatalf("the admin token must not read the audit log: %d", code)
	}
	if code, out := httpJSON(t, "GET", base+"/v1/audit/verify", alice, ""); code != 200 || out["intact"] != true {
		t.Fatalf("audit chain: %d %v", code, out)
	}
	// The gateway's own decision is on record too, naming agent and user.
	_, out = httpJSON(t, "GET", base+"/v1/audit?request_id=q-e2e&action=gateway.SelectFromColumns", alice, "")
	recs := out["records"].([]any)
	if len(recs) != 2 || recs[0].(map[string]any)["actor"] != "sp:research-agent" || recs[0].(map[string]any)["on_behalf_of"] != "user:bob" || recs[1].(map[string]any)["decision"] != "deny" {
		t.Fatalf("gateway decisions: %v", recs)
	}

	// Metrics cover all three listeners and the audit trail, and name nobody.
	resp, err := http.Get(base + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	text := string(raw)
	for _, want := range []string{
		`ostrog_build_info{version="` + version + `"} 1`,
		`ostrog_http_requests_total{listener="api",code="2xx"}`,
		`ostrog_http_requests_total{listener="guard",code="4xx"}`,
		`ostrog_http_requests_total{listener="mcp",code="2xx"}`,
		`ostrog_audit_records_total{component="mcp",decision="allow"}`,
		`ostrog_audit_records_total{component="guard",decision="deny"}`,
		`ostrog_operations_total{operation="catalog_discovery",result="ok"}`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	if strings.Contains(text, "bob") || strings.Contains(text, "candidates") {
		t.Fatalf("metrics must not name users or objects:\n%s", text)
	}

	// A reload signal applies the policy file; a shutdown signal stops the service cleanly.
	_ = syscall.Kill(os.Getpid(), syscall.SIGHUP)
	time.Sleep(200 * time.Millisecond)
	_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("serve exited with %d", code)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not stop")
	}
	if code, out, errs := runCmd("audit-verify", "-db", auditDB); code != 0 {
		t.Fatalf("the audit log must verify after shutdown: %q %q", out, errs)
	}
}

func TestAuditVerifyInPostgres(t *testing.T) {
	t.Setenv("OSTROG_TEST_AUDIT_DSN", "")
	if code, _, errs := runCmd("audit-verify", "-postgres-dsn-env", "OSTROG_TEST_AUDIT_DSN"); code != 1 || !strings.Contains(errs, "is empty") {
		t.Fatalf("a named but empty connection string: %d %q", code, errs)
	}
	t.Setenv("OSTROG_TEST_AUDIT_DSN", "postgres://ostrog:s3cr3t-pass@127.0.0.1:1/audit?sslmode=disable&connect_timeout=2")
	if code, _, errs := runCmd("audit-verify", "-postgres-dsn-env", "OSTROG_TEST_AUDIT_DSN"); code != 1 || strings.Contains(errs, "s3cr3t-pass") {
		t.Fatalf("an unreachable database must fail without leaking the password: %d %q", code, errs)
	}

	dsn := testenv.PostgresSchema(t) // skips without a database
	t.Setenv("OSTROG_TEST_AUDIT_DSN", dsn)
	l, err := audit.OpenPostgres(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for i := 0; i < 3; i++ {
		_ = l.Write(context.Background(), audit.Record{Actor: "user:a", Action: "read"})
	}
	if code, out, errs := runCmd("audit-verify", "-postgres-dsn-env", "OSTROG_TEST_AUDIT_DSN"); code != 0 || !strings.Contains(out, "intact, 3 records, head ") {
		t.Fatalf("intact log: %d %q %q", code, out, errs)
	}
	for _, stmt := range []string{"DROP TRIGGER audit_no_change ON audit", "UPDATE audit SET actor = 'user:b' WHERE seq = 2"} {
		if _, err := l.DB().Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if code, _, errs := runCmd("audit-verify", "-postgres-dsn-env", "OSTROG_TEST_AUDIT_DSN"); code != 1 || !strings.Contains(errs, "broken at record 2") {
		t.Fatalf("tampered log: %d %q", code, errs)
	}
}
