package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fmt"
	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/config"
	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/testenv"
	"net/http/cookiejar"
)

const adminToken = "admin-token-0123456789abcdef"

type env struct {
	t   *testing.T
	rt  *config.Runtime
	srv *httptest.Server
}

func newEnv(t *testing.T, edits ...string) *env {
	t.Helper()
	cfg, err := config.Load(testenv.Examples(t, "../..", edits...))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := cfg.Build(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer((&Server{RT: rt, AdminToken: adminToken}).Handler())
	t.Cleanup(func() { srv.Close(); _ = rt.Close() })
	return &env{t: t, rt: rt, srv: srv}
}

func (e *env) do(method, path, token, body string) (int, map[string]any) {
	e.t.Helper()
	req, err := http.NewRequest(method, e.srv.URL+path, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Cache-Control") != "no-store" {
		e.t.Errorf("%s %s: security headers missing", method, path)
	}
	return resp.StatusCode, out
}

func (e *env) token(ref string) string {
	e.t.Helper()
	code, out := e.do("POST", "/v1/tokens", adminToken, `{"principal":"`+ref+`"}`)
	if code != http.StatusCreated {
		e.t.Fatalf("token for %s: %d %v", ref, code, out)
	}
	return out["token"].(string)
}

func (e *env) audit(f audit.Filter) []audit.Record {
	e.t.Helper()
	recs, err := e.rt.Audit.Query(context.Background(), f)
	if err != nil {
		e.t.Fatal(err)
	}
	return recs
}

func TestHealthAndReadiness(t *testing.T) {
	e := newEnv(t)
	if code, out := e.do("GET", "/healthz", "", ""); code != 200 || out["status"] != "ok" {
		t.Fatalf("healthz: %d %v", code, out)
	}
	code, out := e.do("GET", "/readyz", "", "")
	if code != 200 || out["status"] != "ready" || out["objects"] != float64(5) || out["policies"] == "" || out["audit"] != "sqlite" {
		t.Fatalf("readyz: %d %v", code, out)
	}
	_ = e.rt.Audit.Close()
	if code, _ := e.do("GET", "/readyz", "", ""); code != http.StatusServiceUnavailable {
		t.Fatalf("without an audit log the service is not ready: %d", code)
	}
}

func TestAdminEndpointsNeedTheAdminToken(t *testing.T) {
	e := newEnv(t)
	bob := e.token("user:bob")
	paths := map[string]string{
		"/v1/decisions": "POST", "/v1/credentials/check?object=x": "GET", "/v1/policies/validate": "POST", "/v1/policies/reload": "POST",
		"/v1/identity/sync": "POST", "/v1/catalog/discover": "POST", "/v1/tokens": "POST",
	}
	for path, method := range paths {
		for name, tok := range map[string]string{"no token": "", "wrong token": "not-the-admin-token-0123456789", "user token": bob, "prefix": adminToken[:10]} {
			want := http.StatusUnauthorized
			if name == "user token" && path != "/v1/decisions" && path != "/v1/tokens" && !strings.HasPrefix(path, "/v1/credentials") {
				want = http.StatusForbidden // an operator action: a signed-in person outside the operators group
			}
			if code, _ := e.do(method, path, tok, "{}"); code != want {
				t.Errorf("%s %s with %s: status %d", method, path, name, code)
			}
		}
	}
	// With no admin token configured, the admin endpoints are closed, not open.
	closed := httptest.NewServer((&Server{RT: e.rt}).Handler())
	defer closed.Close()
	req, _ := http.NewRequest("POST", closed.URL+"/v1/tokens", strings.NewReader(`{"principal":"user:bob"}`))
	req.Header.Set("Authorization", "Bearer ")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("admin endpoints must be closed without a configured token: %d", resp.StatusCode)
	}
}

func TestDecisionEndpoint(t *testing.T) {
	e := newEnv(t)
	code, out := e.do("POST", "/v1/decisions", adminToken, `{"principal":"user:bob","object":"tpch.tiny.customer"}`)
	if code != 200 || out["allow"] != true || out["row_filters"].([]any)[0] != "mktsegment = 'BUILDING'" {
		t.Fatalf("bob: %d %v", code, out)
	}
	_, out = e.do("POST", "/v1/decisions", adminToken, `{"principal":"sp:research-agent","on_behalf_of":"user:bob","object":"tpch.tiny.customer","columns":["address"]}`)
	if out["allow"] != true || out["masks"].(map[string]any)["address"] != "'(hidden)'" {
		t.Fatalf("agent for bob: %v", out)
	}
	for name, body := range map[string]string{
		"no grant":            `{"principal":"user:dave","object":"tpch.tiny.customer"}`,
		"unknown user":        `{"principal":"user:nobody","object":"tpch.tiny.nation"}`,
		"untyped":             `{"principal":"bob","object":"tpch.tiny.nation"}`,
		"group":               `{"principal":"group:staff","object":"tpch.tiny.nation"}`,
		"user for user":       `{"principal":"user:bob","on_behalf_of":"user:carol","object":"tpch.tiny.nation"}`,
		"agent for agent":     `{"principal":"sp:research-agent","on_behalf_of":"sp:conn-files","object":"tpch.tiny.nation"}`,
		"agent for nobody":    `{"principal":"sp:research-agent","on_behalf_of":"user:nobody","object":"tpch.tiny.nation"}`,
		"unregistered object": `{"principal":"user:alice","object":"tpch.tiny.lineitem"}`,
	} {
		if code, out := e.do("POST", "/v1/decisions", adminToken, body); code != 200 || out["allow"] != false || out["reason"] == "" {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	for name, body := range map[string]string{"not json": `{`, "unknown field": `{"principal":"user:bob","objekt":"x"}`, "too big": `{"principal":"` + strings.Repeat("x", 2<<20) + `"}`} {
		if code, _ := e.do("POST", "/v1/decisions", adminToken, body); code != http.StatusBadRequest {
			t.Errorf("%s: status %d", name, code)
		}
	}
}

func TestCredentialCheck(t *testing.T) {
	e := newEnv(t)
	for obj, want := range map[string]bool{"tpch.tiny.nation": true, "tpch.tiny.customer": false, "tpch.tiny.supplier": false, "nope": false} {
		code, out := e.do("GET", "/v1/credentials/check?object="+obj, adminToken, "")
		if code != 200 || out["allowed"] != want {
			t.Errorf("%s: %d %v", obj, code, out)
		}
	}
}

func TestTokens(t *testing.T) {
	e := newEnv(t)
	code, out := e.do("POST", "/v1/tokens", adminToken, `{"principal":"user:bob"}`)
	if code != http.StatusCreated || len(out["token"].(string)) != 64 || out["expires"] == "" {
		t.Fatalf("issue: %d %v", code, out)
	}
	for name, body := range map[string]string{"unknown": `{"principal":"user:nobody"}`, "group": `{"principal":"group:staff"}`, "untyped": `{"principal":"bob"}`, "bad json": `[`} {
		if code, _ := e.do("POST", "/v1/tokens", adminToken, body); code != http.StatusBadRequest {
			t.Errorf("%s: status %d", name, code)
		}
	}
	recs := e.audit(audit.Filter{Action: "token.issue"})
	if len(recs) != 1 || recs[0].Object != "user:bob" || recs[0].Actor != "admin" {
		t.Fatalf("issuing a token is audited: %+v", recs)
	}
	// No audit record, no token.
	_ = e.rt.Audit.Close()
	if code, out := e.do("POST", "/v1/tokens", adminToken, `{"principal":"user:bob"}`); code != http.StatusServiceUnavailable || out["token"] != nil {
		t.Fatalf("a token that cannot be recorded must not be issued: %d %v", code, out)
	}
}

// Scenario: Attempt to change a record. Requirement: Queryable by security.
func TestAuditIsSecurityOnlyAndAppendOnly(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.token("user:alice"), e.token("user:bob")
	agent := e.token("sp:research-agent")
	for name, tok := range map[string]string{"anonymous": "", "admin": adminToken, "agent": agent} {
		if code, _ := e.do("GET", "/v1/audit", tok, ""); code != http.StatusUnauthorized {
			t.Errorf("%s must not read the audit log: %d", name, code)
		}
	}
	if code, _ := e.do("GET", "/v1/audit", bob, ""); code != http.StatusForbidden {
		t.Fatal("a user outside the security group must not read the audit log")
	}
	if code, _ := e.do("GET", "/v1/audit/verify", bob, ""); code != http.StatusForbidden {
		t.Fatal("a user outside the security group must not verify the audit log")
	}
	code, out := e.do("GET", "/v1/audit?action=token.issue&limit=2", alice, "")
	if code != 200 || len(out["records"].([]any)) != 2 {
		t.Fatalf("security reads the log: %d %v", code, out)
	}
	if code, out := e.do("GET", "/v1/audit?actor=user:nobody", alice, ""); code != 200 || len(out["records"].([]any)) != 0 {
		t.Fatalf("an empty result is an empty list: %d %v", code, out)
	}
	if code, out := e.do("GET", "/v1/audit?from=2020-01-01T00:00:00Z&to=2100-01-01T00:00:00Z&decision=allow&on_behalf_of=&object=user:bob&request_id=", alice, ""); code != 200 || len(out["records"].([]any)) != 1 {
		t.Fatalf("filters: %d %v", code, out)
	}
	for _, q := range []string{"from=yesterday", "to=12:00", "limit=abc", "limit=-1", "limit=0"} {
		if code, _ := e.do("GET", "/v1/audit?"+q, alice, ""); code != http.StatusBadRequest {
			t.Errorf("%s: status %d", q, code)
		}
	}
	if recs := e.audit(audit.Filter{Action: "audit.query", Actor: "user:alice"}); len(recs) != 3 {
		t.Fatalf("reading the audit log is itself audited: %d records", len(recs))
	}
	for i, m := range []string{"DELETE", "PUT", "PATCH", "POST"} {
		tok := []string{alice, bob, adminToken, ""}[i]
		for _, p := range []string{"/v1/audit", "/v1/audit/1"} {
			if code, _ := e.do(m, p, tok, `{"actor":"nobody"}`); code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s: status %d", m, p, code)
			}
		}
	}
	recs := e.audit(audit.Filter{Action: "audit.modify_attempt"})
	if len(recs) != 8 || recs[0].Actor != "user:alice" || recs[2].Actor != "user:bob" || recs[4].Actor != "admin" || recs[6].Actor != "anonymous" || recs[0].Decision != "deny" {
		t.Fatalf("every attempt to change the log is refused and recorded: %+v", recs)
	}
	code, out = e.do("GET", "/v1/audit/verify", alice, "")
	if code != 200 || out["intact"] != true || out["head"].(map[string]any)["count"].(float64) < 10 {
		t.Fatalf("verify: %d %v", code, out)
	}
}

// Scenario: Policy change fails its tests. Scenario: Policy change passes.
func TestInvalidPolicyIsNotApplied(t *testing.T) {
	e := newEnv(t)
	good := e.rt.Policies.Current().Version()
	path := e.rt.Config.Path(e.rt.Config.Files.Policies)
	src, _ := os.ReadFile(path)
	code, out := e.do("POST", "/v1/policies/validate", adminToken, string(src))
	if code != 200 || out["valid"] != true || out["version"] != good || out["policies"] != float64(5) {
		t.Fatalf("validate: %d %v", code, out)
	}
	broken := strings.Replace(string(src), "groups_any: [recruiting, hr]", "groups_any: [hr]", 1)
	if code, out := e.do("POST", "/v1/policies/validate", adminToken, broken); code != 200 || out["valid"] != false || !strings.Contains(out["error"].(string), "recruiter reads personal data") {
		t.Fatalf("validate broken: %d %v", code, out)
	}
	if code, _ := e.do("POST", "/v1/policies/validate", adminToken, strings.Repeat("#", 5<<20)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized policy document: %d", code)
	}
	_ = os.WriteFile(path, []byte(broken), 0o600)
	code, out = e.do("POST", "/v1/policies/reload", adminToken, "")
	if code != http.StatusUnprocessableEntity || out["applied"] != false || out["active"] != good || e.rt.Policies.Current().Version() != good {
		t.Fatalf("a failing change must not be applied: %d %v", code, out)
	}
	changed := strings.Replace(string(src), "Personal data is readable", "Personal data stays readable", 1)
	_ = os.WriteFile(path, []byte(changed), 0o600)
	code, out = e.do("POST", "/v1/policies/reload", adminToken, "")
	if code != 200 || out["applied"] != true || out["version"] == good || e.rt.Policies.Current().Version() != out["version"] {
		t.Fatalf("a passing change must be applied: %d %v", code, out)
	}
	recs := e.audit(audit.Filter{Action: "policy.apply"})
	if len(recs) != 3 || recs[1].Decision != "deny" || recs[2].Decision != "allow" || recs[2].Object != out["version"] {
		t.Fatalf("the policy set version is written to the audit log: %+v", recs)
	}
}

// Scenario: Class lowered without approval. Scenario: Class raised.
func TestClassChangeAndReview(t *testing.T) {
	e := newEnv(t)
	alice, bob, dave := e.token("user:alice"), e.token("user:bob"), e.token("user:dave")
	agent := e.token("sp:research-agent")
	body := func(obj, class string) string { return `{"object":"` + obj + `","class":"` + class + `"}` }
	// Nobody but a holder of MODIFY (or the owner) may change a class.
	for name, tok := range map[string]string{"no token": "", "admin": adminToken, "agent": agent} {
		if code, _ := e.do("POST", "/v1/objects/class", tok, body("tpch.tiny.orders", "confidential")); code != http.StatusUnauthorized {
			t.Errorf("%s: status %d", name, code)
		}
	}
	for _, obj := range []string{"tpch.tiny.orders", "tpch.tiny.missing"} {
		if code, _ := e.do("POST", "/v1/objects/class", bob, body(obj, "confidential")); code != http.StatusForbidden {
			t.Errorf("bob on %s: SELECT is not MODIFY, and a missing object looks the same", obj)
		}
	}
	// alice owns the catalog: raising applies at once.
	if code, out := e.do("POST", "/v1/objects/class", alice, body("tpch.tiny.orders", "personal")); code != 200 || out["applied"] != true {
		t.Fatalf("raise: %d %v", code, out)
	}
	if code, _ := e.do("POST", "/v1/objects/class", alice, body("tpch.tiny.orders", "galactic")); code != http.StatusBadRequest {
		t.Fatal("unknown class accepted")
	}
	if code, _ := e.do("POST", "/v1/objects/class", alice, `{"object":1}`); code != http.StatusBadRequest {
		t.Fatal("malformed body accepted")
	}
	// Lowering by someone outside security waits for a review. Make dave the owner of the table.
	if err := e.rt.Grants.TransferOwnership(mustUser(t, e, "alice"), "tpch.tiny.orders", "user:dave"); err != nil {
		t.Fatal(err)
	}
	code, out := e.do("POST", "/v1/objects/class", dave, body("tpch.tiny.orders", "internal"))
	if code != http.StatusAccepted || out["applied"] != false {
		t.Fatalf("lowering must wait: %d %v", code, out)
	}
	waiting := out["waiting"].([]any)[0].(map[string]any)
	id := int(waiting["id"].(float64))
	if waiting["approver"] != "security" || waiting["field"] != "data_class" {
		t.Fatalf("%v", waiting)
	}
	if res, _ := e.rt.Objects.Get("tpch.tiny.orders"); res.DataClass != "personal" {
		t.Fatal("the old class stays in force until approved")
	}
	if code, _ := e.do("GET", "/v1/reviews", dave, ""); code != http.StatusForbidden {
		t.Fatal("only security lists reviews")
	}
	if code, _ := e.do("GET", "/v1/reviews", adminToken, ""); code != http.StatusUnauthorized {
		t.Fatal("the admin token does not read the queue")
	}
	approve := "/v1/requests/" + itoa(id) + "/approve"
	if code, _ := e.do("POST", approve, dave, ""); code != http.StatusConflict && code != http.StatusForbidden {
		t.Fatalf("the requester does not approve their own lowering: %d", code)
	}
	if code, _ := e.do("POST", approve, adminToken, ""); code != http.StatusUnauthorized {
		t.Fatal("the admin token cannot approve a review")
	}
	// alice is in security: she sees the queue and decides.
	code, out = e.do("GET", "/v1/reviews", alice, "")
	if code != 200 || len(out["reviews"].([]any)) != 1 {
		t.Fatalf("reviews: %d %v", code, out)
	}
	first := out["reviews"].([]any)[0].(map[string]any)
	if first["object"] != "tpch.tiny.orders" || first["current"] != "personal" || first["value"] != "internal" || first["requester"] != "user:dave" || first["may_decide"] != true || first["created"] == nil {
		t.Fatalf("%v", first)
	}
	if code, _ := e.do("POST", "/v1/requests/999/approve", alice, ""); code != http.StatusNotFound {
		t.Fatal("unknown review accepted")
	}
	// A rejection needs a reason, keeps the old class, and the requester reads the reason.
	if code, _ := e.do("POST", "/v1/requests/"+itoa(id)+"/reject", alice, `{"reason":" "}`); code != http.StatusBadRequest {
		t.Fatal("a rejection without a reason")
	}
	if code, out := e.do("POST", "/v1/requests/"+itoa(id)+"/reject", alice, `{"reason":"still personal data"}`); code != 200 {
		t.Fatalf("reject: %d %v", code, out)
	}
	if res, _ := e.rt.Objects.Get("tpch.tiny.orders"); res.DataClass != "personal" {
		t.Fatal("a rejected lowering changes nothing")
	}
	code, out = e.do("GET", "/v1/catalog/objects/tpch.tiny.orders/requests", dave, "")
	if code != 200 || out["requests"].([]any)[0].(map[string]any)["decision_reason"] != "still personal data" {
		t.Fatalf("the requester sees the reason: %d %v", code, out)
	}
	if code, out = e.do("GET", "/v1/reviews", alice, ""); code != 200 || len(out["reviews"].([]any)) != 0 {
		t.Fatalf("a decided review leaves the queue: %d %v", code, out)
	}
	// Asked again and approved: the new class applies.
	_, out = e.do("POST", "/v1/objects/class", dave, body("tpch.tiny.orders", "internal"))
	id = int(out["waiting"].([]any)[0].(map[string]any)["id"].(float64))
	if code, out := e.do("POST", "/v1/requests/"+itoa(id)+"/approve", alice, ""); code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}
	if res, _ := e.rt.Objects.Get("tpch.tiny.orders"); res.DataClass != "internal" {
		t.Fatal("the approved class must apply")
	}
	recs := e.audit(audit.Filter{Object: "tpch.tiny.orders"})
	var actions []string
	for _, r := range recs {
		actions = append(actions, r.Action+" by "+r.Actor)
	}
	want := "request.file by user:dave,object.class_change by user:alice,request.approve by user:alice"
	if got := strings.Join(actions, ","); !strings.Contains(got, "object.class_change by user:alice,ownership.transfer by user:alice,request.file by user:dave,request.approve_refused by user:dave,request.reject by user:alice") {
		t.Fatalf("class changes are audited: %v", actions)
	}
	if !strings.HasSuffix(strings.Join(actions, ","), want) {
		t.Fatalf("class changes are audited: %v", actions)
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func mustUser(t *testing.T, e *env, id string) model.Principal {
	t.Helper()
	p, err := e.rt.Directory.User(id)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestIdentitySyncEndpoint(t *testing.T) {
	e := newEnv(t)
	code, out := e.do("POST", "/v1/identity/sync", adminToken, "")
	if code != 200 || out["failed"] != false || out["updated"] != float64(5) {
		t.Fatalf("sync: %d %v", code, out)
	}
	dir := filepath.Join(filepath.Dir(e.rt.Config.Path("x")), "directory.yaml")
	_ = os.WriteFile(dir, []byte("users:\n  - {id: alice, active: true, groups: [staff, security]}\n"), 0o600)
	if code, out := e.do("POST", "/v1/identity/sync", adminToken, ""); code != http.StatusBadGateway || !strings.Contains(out["error"].(string), "refusing") {
		t.Fatalf("a mass removal must be refused: %d %v", code, out)
	}
	if code, out := e.do("POST", "/v1/identity/sync?force=true", adminToken, ""); code != 200 || out["removed"] != float64(4) {
		t.Fatalf("forced sync: %d %v", code, out)
	}
	recs := e.audit(audit.Filter{Action: "identity.sync_requested"})
	if len(recs) != 3 || !strings.Contains(string(recs[2].Details), "true") {
		t.Fatalf("sync requests are audited: %+v", recs)
	}
	_ = os.WriteFile(dir, []byte("users: ["), 0o600)
	if code, _ := e.do("POST", "/v1/identity/sync", adminToken, ""); code != http.StatusBadGateway {
		t.Fatalf("a broken directory file: %d", code)
	}
	_ = e.rt.Audit.Close()
	if code, _ := e.do("POST", "/v1/identity/sync", adminToken, ""); code != http.StatusServiceUnavailable {
		t.Fatalf("without the audit log the sync is refused: %d", code)
	}
}

func TestDiscoverEndpoint(t *testing.T) {
	uc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/schemas"):
			_, _ = io.WriteString(w, `{"schemas":[{"name":"web"}]}`)
		case strings.HasSuffix(r.URL.Path, "/tables"):
			_, _ = io.WriteString(w, `{"tables":[{"name":"pages","catalog_name":"main","schema_name":"web"}]}`)
		default:
			_, _ = io.WriteString(w, `{"name":"pages","catalog_name":"main","schema_name":"web","columns":[{"name":"title","type_name":"STRING"}]}`)
		}
	}))
	e := newEnv(t, "url: http://unitycatalog:8080", "url: "+uc.URL)
	code, out := e.do("POST", "/v1/catalog/discover", adminToken, "")
	if code != 200 || out["registered"] != float64(1) {
		t.Fatalf("discover: %d %v", code, out)
	}
	if _, ok := e.rt.Objects.Get("main.web.pages"); !ok {
		t.Fatal("the discovered table must be registered")
	}
	uc.Close()
	if code, _ := e.do("POST", "/v1/catalog/discover", adminToken, ""); code != http.StatusBadGateway {
		t.Fatalf("an unreachable catalog: %d", code)
	}
}

func TestTrinoEndpointsAreMounted(t *testing.T) {
	e := newEnv(t)
	body := `{"input":{"context":{"identity":{"user":"bob"},"queryId":"q"},"action":{"operation":"SelectFromColumns","resource":{"table":{"catalogName":"tpch","schemaName":"tiny","tableName":"customer","columns":["name"]}}}}}`
	if code, out := e.do("POST", "/v1/data/trino/allow", "", body); code != 200 || out["result"] != true {
		t.Fatalf("allow: %d %v", code, out)
	}
	// A catalog outside the configured map is not served.
	other := strings.Replace(body, `"catalogName":"tpch"`, `"catalogName":"system"`, 1)
	if _, out := e.do("POST", "/v1/data/trino/allow", "", other); out["result"] != false {
		t.Fatalf("unmapped catalog: %v", out)
	}
	// With a path key, the plain path is gone.
	keyed := httptest.NewServer((&Server{RT: e.rt, AdminToken: adminToken, OPAPathKey: "0123456789abcdef01234567"}).Handler())
	defer keyed.Close()
	for path, want := range map[string]int{"/v1/data/trino/allow": http.StatusNotFound, "/v1/data/0123456789abcdef01234567/trino/allow": http.StatusOK, "/v1/data/wrong/trino/allow": http.StatusNotFound} {
		resp, err := http.Post(keyed.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: status %d, want %d", path, resp.StatusCode, want)
		}
	}
	if code, _ := e.do("GET", "/v1/nothing-here", adminToken, ""); code != http.StatusNotFound {
		t.Fatal("unknown path")
	}
}

func TestServiceUserFromConfiguration(t *testing.T) {
	t.Setenv("OSTROG_TRINO_PASSWORD", "pw")
	e := newEnv(t, "# service_user: ostrog-mcp", "service_user: ostrog-mcp", "# password_env: OSTROG_TRINO_PASSWORD", "password_env: OSTROG_TRINO_PASSWORD")
	imp := func(caller string) string {
		return `{"input":{"context":{"identity":{"user":"` + caller + `"}},"action":{"operation":"ImpersonateUser","resource":{"user":{"user":"bob"}}}}}`
	}
	if _, out := e.do("POST", "/v1/data/trino/allow", "", imp("ostrog-mcp")); out["result"] != true {
		t.Fatal("the configured service identity may run queries as a user")
	}
	if _, out := e.do("POST", "/v1/data/trino/allow", "", imp("alice")); out["result"] != false {
		t.Fatal("a user may not")
	}
}

func getText(t *testing.T, url, token string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func TestMetricsEndpoint(t *testing.T) {
	e := newEnv(t)
	if code, _ := e.do("POST", "/v1/tokens", adminToken, `{"principal":"user:bob"}`); code != http.StatusCreated {
		t.Fatalf("token: %d", code)
	}
	code, body := getText(t, e.srv.URL+"/metrics", "")
	if code != http.StatusOK {
		t.Fatalf("metrics: %d %s", code, body)
	}
	for _, line := range []string{
		`ostrog_audit_records_total{component="token",decision="allow"} 1`,
		"# TYPE ostrog_audit_append_duration_seconds histogram",
		"ostrog_registered_objects 5",
	} {
		if !strings.Contains(body, line+"\n") {
			t.Errorf("missing %q in:\n%s", line, body)
		}
	}
	if strings.Contains(body, "bob") {
		t.Fatal("metrics must not name a principal")
	}

	// With a token configured, the endpoint is closed to everybody else.
	const metricsToken = "metrics-token-0123456789abcdef"
	closed := httptest.NewServer((&Server{RT: e.rt, AdminToken: adminToken, MetricsToken: metricsToken}).Handler())
	defer closed.Close()
	for name, tok := range map[string]string{"nobody": "", "a wrong token": "wrong", "the admin token": adminToken} {
		if code, body := getText(t, closed.URL+"/metrics", tok); code != http.StatusUnauthorized || strings.Contains(body, "ostrog_") {
			t.Errorf("%s must not read metrics: %d", name, code)
		}
	}
	if code, body := getText(t, closed.URL+"/metrics", metricsToken); code != http.StatusOK || !strings.Contains(body, "ostrog_policies 5") {
		t.Fatalf("the metrics token must work: %d", code)
	}
}

// Scenario: the API accepts the identity provider's tokens and stops issuing its own.
func TestProviderTokensOnTheAPI(t *testing.T) {
	p := testenv.NewOIDCProvider(t)
	e := newEnv(t, "  token_ttl: 1h\n", "  token_ttl: 1h\n"+p.YAML(""))
	alice := p.Token(t, map[string]any{"sub": "u-alice", "preferred_username": "alice", "azp": "ostrog-web"})
	bob := p.Token(t, map[string]any{"sub": "u-bob", "preferred_username": "bob", "azp": "ostrog-web"})
	if code, _ := e.do("GET", "/v1/audit", alice, ""); code != http.StatusOK {
		t.Fatalf("security reads the audit log with a provider token: %d", code)
	}
	if code, _ := e.do("GET", "/v1/audit", bob, ""); code != http.StatusForbidden {
		t.Fatalf("bob: %d", code)
	}
	for name, tok := range map[string]string{
		"expired":   p.Token(t, map[string]any{"preferred_username": "alice", "exp": 1}),
		"audience":  p.Token(t, map[string]any{"preferred_username": "alice", "aud": "elsewhere"}),
		"no person": p.Token(t, map[string]any{"sub": "x"}),
	} {
		if code, _ := e.do("GET", "/v1/audit", tok, ""); code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, code)
		}
	}
	// A person the provider knows and the directory does not is created, with no rights.
	if code, _ := e.do("GET", "/v1/audit", p.Token(t, map[string]any{"preferred_username": "mallory"}), ""); code != http.StatusForbidden {
		t.Errorf("a person created at sign-in is signed in and holds no role: %d", code)
	}
	if recs := e.audit(audit.Filter{Action: "identity.user_created_at_sign_in"}); len(recs) != 1 || recs[0].Object != "user:mallory" {
		t.Fatalf("the creation is recorded: %+v", recs)
	}
	if recs := e.audit(audit.Filter{Action: "identity.token_refused"}); len(recs) != 3 {
		t.Fatalf("refusals are recorded: %+v", recs)
	}
	code, out := e.do("POST", "/v1/tokens", adminToken, `{"principal":"user:bob"}`)
	if code != http.StatusForbidden || out["token"] != nil {
		t.Fatalf("own tokens are off with a provider: %d %v", code, out)
	}
	if recs := e.audit(audit.Filter{Action: "token.issue"}); len(recs) != 0 {
		t.Fatalf("nothing was issued: %+v", recs)
	}
}

// signInEnv is the service with sign-in to the web interface configured. The public
// address has to be known before the configuration is loaded, so the listener comes first.
func signInEnv(t *testing.T, p *testenv.OIDCProvider, extra string) (*env, *http.Client) {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	public := "http://" + srv.Listener.Addr().String()
	cfg, err := config.Load(testenv.Examples(t, "../..", "  token_ttl: 1h\n",
		"  token_ttl: 1h\n"+p.YAML(extra+"    browser: {client_id: ostrog-web, public_url: '"+public+"'}\n")))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := cfg.Build(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = (&Server{RT: rt, AdminToken: adminToken}).Handler()
	srv.Start()
	t.Cleanup(func() { srv.Close(); _ = rt.Close() })
	jar, _ := cookiejar.New(nil)
	return &env{t: t, rt: rt, srv: srv}, &http.Client{Jar: jar}
}

func getJSON(t *testing.T, c *http.Client, method, target string, hdr map[string]string) (int, map[string]any, string) {
	t.Helper()
	req, _ := http.NewRequest(method, target, strings.NewReader("{}"))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, resp.Request.URL.Path + "?" + resp.Request.URL.RawQuery
}

// Scenarios: returning from the provider opens a session; the page never holds a token;
// a session reaches the security API; a forged request is refused; sign-out.
func TestSignInToTheWebInterface(t *testing.T) {
	p := testenv.NewOIDCProvider(t)
	p.SignInAs = "alice"
	e, browser := signInEnv(t, p, "")
	base := e.srv.URL

	if code, out, _ := getJSON(t, browser, "GET", base+"/v1/session", nil); code != 200 || out["sign_in"] != true || out["user"] != nil {
		t.Fatalf("before sign-in: %d %v", code, out)
	}
	if code, _, _ := getJSON(t, browser, "GET", base+"/v1/audit", nil); code != http.StatusUnauthorized {
		t.Fatalf("no session, no audit log: %d", code)
	}
	// The whole flow: to the provider and back, landing on the page that was asked for.
	// (What the page itself answers is the interface's business: a binary built without
	// it says so there. Only where the browser lands matters here.)
	_, _, landed := getJSON(t, browser, "GET", base+"/ui/auth/login?return=/ui/audit", nil)
	if landed != "/ui/audit?" {
		t.Fatalf("sign-in landed on %s", landed)
	}
	code, ses, _ := getJSON(t, browser, "GET", base+"/v1/session", nil)
	csrf, _ := ses["csrf"].(string)
	if code != 200 || ses["user"] != "alice" || len(csrf) != 43 || len(ses) != 6 || ses["security"] != true || ses["operator"] != false || len(ses["groups"].([]any)) != 2 {
		t.Fatalf("session: %d %v", code, ses)
	}
	if code, _, _ := getJSON(t, browser, "GET", base+"/v1/audit", nil); code != 200 {
		t.Fatalf("security reads the audit log from the interface: %d", code)
	}
	// A changing request needs the interface's header and origin; without them it is anonymous.
	if code, _, _ := getJSON(t, browser, "POST", base+"/v1/objects/class", nil); code != http.StatusUnauthorized {
		t.Fatalf("forged: %d", code)
	}
	own := map[string]string{"X-Ostrog-CSRF": csrf, "Origin": base}
	if code, _, _ := getJSON(t, browser, "POST", base+"/v1/objects/class", own); code == http.StatusUnauthorized {
		t.Fatal("the interface's own request must be authenticated")
	}
	if recs := e.audit(audit.Filter{Action: "web.sign_in"}); len(recs) != 1 || recs[0].Actor != "alice" {
		t.Fatalf("sign-in is recorded: %+v", recs)
	}
	// Sign-out ends it.
	if code, _, _ := getJSON(t, browser, "POST", base+"/ui/auth/logout", own); code != http.StatusNoContent {
		t.Fatalf("sign-out: %d", code)
	}
	if code, out, _ := getJSON(t, browser, "GET", base+"/v1/session", nil); code != 200 || out["user"] != nil {
		t.Fatalf("after sign-out: %v", out)
	}
	if recs := e.audit(audit.Filter{Action: "web.sign_out"}); len(recs) != 1 {
		t.Fatalf("sign-out is recorded: %+v", recs)
	}
}

// Scenarios: a person created at first sign-in; and the same person refused when configured so.
func TestFirstSignInToTheWebInterface(t *testing.T) {
	p := testenv.NewOIDCProvider(t)
	p.SignInAs = "mallory"
	e, browser := signInEnv(t, p, "")
	if _, _, landed := getJSON(t, browser, "GET", e.srv.URL+"/ui/auth/login", nil); landed != "/ui/?" {
		t.Fatalf("landed on %s", landed)
	}
	code, ses, _ := getJSON(t, browser, "GET", e.srv.URL+"/v1/session", nil)
	if code != 200 || ses["user"] != "mallory" || len(ses["groups"].([]any)) != 0 {
		t.Fatalf("created with no groups: %v", ses)
	}
	if code, _, _ := getJSON(t, browser, "GET", e.srv.URL+"/v1/audit", nil); code != http.StatusForbidden {
		t.Fatalf("and with no role: %d", code)
	}
	if recs := e.audit(audit.Filter{Action: "identity.user_created_at_sign_in"}); len(recs) != 1 || recs[0].Object != "user:mallory" {
		t.Fatalf("%+v", recs)
	}

	strict, browser2 := signInEnv(t, p, "    unknown_users: refuse\n")
	if _, _, landed := getJSON(t, browser2, "GET", strict.srv.URL+"/ui/auth/login", nil); landed != "/ui/sign-in-refused?reason=person" {
		t.Fatalf("%s", landed)
	}
	if recs := strict.audit(audit.Filter{Action: "web.sign_in_refused"}); len(recs) != 1 || recs[0].Actor != "mallory" {
		t.Fatalf("%+v", recs)
	}
}

// Scenario: No provider configured.
func TestNoSignInWithoutConfiguration(t *testing.T) {
	e := newEnv(t)
	if code, out := e.do("GET", "/v1/session", "", ""); code != 200 || out["sign_in"] != false || len(out) != 1 {
		t.Fatalf("%d %v", code, out)
	}
	for _, path := range []string{"/ui/auth/login", "/ui/auth/callback", "/ui/auth/anything"} {
		resp, err := http.Get(e.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", path, resp.StatusCode)
		}
	}
}

// Requirement: Search honours BROWSE; Search filters carry counts. Over HTTP, with a
// token and with a session of the web interface.
func TestCatalogSearchRoute(t *testing.T) {
	p := testenv.NewOIDCProvider(t)
	e, browser := signInEnv(t, p, "")
	base := e.srv.URL
	if code, _, _ := getJSON(t, http.DefaultClient, "GET", base+"/v1/catalog/search", nil); code != http.StatusUnauthorized {
		t.Fatalf("nobody signed in: %d", code)
	}
	bob := map[string]string{"Authorization": "Bearer " + p.Token(t, map[string]any{"sub": "u-bob", "preferred_username": "bob"})}
	code, out, _ := getJSON(t, http.DefaultClient, "GET", base+"/v1/catalog/search?class=internal&q=tpch", bob)
	if code != 200 || out["total"] != float64(2) || len(out["items"].([]any)) != 2 {
		t.Fatalf("%d %v", code, out)
	}
	first := out["items"].([]any)[0].(map[string]any)
	if first["name"] != "tpch.tiny.customer" || first["owner"] != "user:alice" || first["readable"] != true || first["columns"] != nil {
		t.Fatalf("an item is metadata only: %v", first)
	}
	for _, facet := range []string{"types", "classes", "tags", "owners"} {
		if _, ok := out[facet].([]any); !ok {
			t.Fatalf("%s: %v", facet, out[facet])
		}
	}
	for _, bad := range []string{"limit=x", "offset=-1", "q=" + strings.Repeat("a", 201), "tag=" + strings.Repeat("a&tag=", 21)} {
		if code, _, _ := getJSON(t, http.DefaultClient, "GET", base+"/v1/catalog/search?"+bad, bob); code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad[:8], code)
		}
	}
	// A person created at first sign-in holds no BROWSE: an empty catalog, through the session.
	p.SignInAs = "mallory"
	_, _, _ = getJSON(t, browser, "GET", base+"/ui/auth/login", nil)
	code, out, _ = getJSON(t, browser, "GET", base+"/v1/catalog/search", nil)
	if code != 200 || out["total"] != float64(0) || len(out["items"].([]any)) != 0 || len(out["tags"].([]any)) != 0 {
		t.Fatalf("%d %v", code, out)
	}
	if recs := e.audit(audit.Filter{Action: "catalog.search"}); len(recs) != 2 || recs[0].Actor != "user:bob" || recs[1].Actor != "user:mallory" {
		t.Fatalf("searches are recorded: %+v", recs)
	}
	// No audit, no search.
	_ = e.rt.Audit.Close()
	if code, out, _ := getJSON(t, http.DefaultClient, "GET", base+"/v1/catalog/search", bob); code != http.StatusServiceUnavailable || out["items"] != nil {
		t.Fatalf("%d %v", code, out)
	}
}

// Requirement: Allowed actions per object, over HTTP. Scenarios: reader, owner, stale
// answer, object without BROWSE.
func TestObjectPageRoute(t *testing.T) {
	p := testenv.NewOIDCProvider(t)
	e, _ := signInEnv(t, p, "")
	base := e.srv.URL
	as := func(user string) map[string]string {
		return map[string]string{"Authorization": "Bearer " + p.Token(t, map[string]any{"sub": "u-" + user, "preferred_username": user})}
	}
	action := func(out map[string]any) map[string]any {
		for _, a := range out["actions"].([]any) {
			if m := a.(map[string]any); m["action"] == "change_class" {
				return m
			}
		}
		t.Fatalf("no class action in %v", out["actions"])
		return nil
	}

	if code, _, _ := getJSON(t, http.DefaultClient, "GET", base+"/v1/catalog/objects/tpch.tiny.orders", nil); code != http.StatusUnauthorized {
		t.Fatalf("nobody signed in: %d", code)
	}
	code, out, _ := getJSON(t, http.DefaultClient, "GET", base+"/v1/catalog/objects/tpch.tiny.orders", as("bob"))
	if code != 200 || out["name"] != "tpch.tiny.orders" || out["owner"] != "user:alice" || len(out["columns"].([]any)) == 0 || len(out["classes"].([]any)) < 3 {
		t.Fatalf("%d %v", code, out)
	}
	if a := action(out); a["action"] != "change_class" || a["allowed"] != false || a["reason"] != "needs_modify" {
		t.Fatalf("a reader: %v", a)
	}
	// A person with no grants, a missing object and a malformed name all look the same.
	var answers []string
	for _, c := range []struct{ user, object string }{{"mallory", "tpch.tiny.orders"}, {"bob", "tpch.tiny.missing"}, {"bob", "x"}} {
		code, out, _ := getJSON(t, http.DefaultClient, "GET", base+"/v1/catalog/objects/"+c.object, as(c.user))
		answers = append(answers, fmt.Sprint(code, out))
	}
	if answers[0] != answers[1] || answers[1] != answers[2] || !strings.HasPrefix(answers[0], "404 ") {
		t.Fatalf("%v", answers)
	}
	// The owner is offered the change, and it works.
	_, out, _ = getJSON(t, http.DefaultClient, "GET", base+"/v1/catalog/objects/tpch.tiny.orders", as("alice"))
	if a := action(out); a["allowed"] != true || a["reason"] != nil {
		t.Fatalf("the owner: %v", a)
	}
	// Stale answer: dave is made owner, loads the page, then loses the object before saving.
	if err := e.rt.Grants.TransferOwnership(mustUser(t, e, "alice"), "tpch.tiny.orders", "user:dave"); err != nil {
		t.Fatal(err)
	}
	_, out, _ = getJSON(t, http.DefaultClient, "GET", base+"/v1/catalog/objects/tpch.tiny.orders", as("dave"))
	if action(out)["allowed"] != true {
		t.Fatalf("dave owns it now: %v", out["actions"])
	}
	if err := e.rt.Grants.TransferOwnership(mustUser(t, e, "dave"), "tpch.tiny.orders", "user:carol"); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.do("POST", "/v1/objects/class", as("dave")["Authorization"][7:], `{"object":"tpch.tiny.orders","class":"personal"}`); code != http.StatusForbidden {
		t.Fatalf("the save is checked again and refused: %d", code)
	}
	if recs := e.audit(audit.Filter{Action: "object.class_change_refused"}); len(recs) != 1 || recs[0].Actor != "user:dave" || recs[0].Object != "tpch.tiny.orders" || recs[0].Decision != "deny" {
		t.Fatalf("the refused save is recorded: %+v", recs)
	}
	_, out, _ = getJSON(t, http.DefaultClient, "GET", base+"/v1/catalog/objects/tpch.tiny.orders", as("dave"))
	if action(out)["allowed"] != false {
		t.Fatal("the reloaded page no longer offers the change")
	}
	if res, _ := e.rt.Objects.Get("tpch.tiny.orders"); res.DataClass != "internal" {
		t.Fatalf("nothing changed: %s", res.DataClass)
	}
	_ = e.rt.Audit.Close()
	if code, _, _ := getJSON(t, http.DefaultClient, "GET", base+"/v1/catalog/objects/tpch.tiny.orders", as("bob")); code != http.StatusServiceUnavailable {
		t.Fatalf("no audit, no page: %d", code)
	}
}

// Requirements: Editing a description and tags; Version history of an object.
func TestEditAndVersionHistoryRoutes(t *testing.T) {
	p := testenv.NewOIDCProvider(t)
	e, _ := signInEnv(t, p, "")
	tok := func(user string) string {
		return p.Token(t, map[string]any{"sub": "u-" + user, "preferred_username": user})
	}
	alice, bob := tok("alice"), tok("bob")
	const obj = "tpch.tiny.orders"

	// Scenario: No MODIFY - refused and recorded, exactly as for an object that does not exist.
	for _, o := range []string{obj, "tpch.tiny.missing"} {
		if code, _ := e.do("POST", "/v1/objects/edit", bob, `{"object":"`+o+`","description":"x"}`); code != http.StatusForbidden {
			t.Errorf("%s: %d", o, code)
		}
	}
	if recs := e.audit(audit.Filter{Action: "object.edit_refused"}); len(recs) != 2 || recs[0].Actor != "user:bob" || recs[0].Decision != "deny" {
		t.Fatalf("%+v", recs)
	}
	// Scenario: Description edited.
	code, out := e.do("POST", "/v1/objects/edit", alice, `{"object":"`+obj+`","description":"Orders of customers","tags":{"domain":"sales"}}`)
	if code != 200 || out["changed"] != true {
		t.Fatalf("%d %v", code, out)
	}
	// Scenario: Nothing changed.
	if code, out := e.do("POST", "/v1/objects/edit", alice, `{"object":"`+obj+`","description":"Orders of customers"}`); code != 200 || out["changed"] != false {
		t.Fatalf("%d %v", code, out)
	}
	// Scenario: Tag outside the dictionary; and malformed saves.
	for name, body := range map[string]string{"tag": `{"object":"` + obj + `","tags":{"colour":"red"}}`, "nothing": `{"object":"` + obj + `"}`, "junk": `[`} {
		if code, _ := e.do("POST", "/v1/objects/edit", alice, body); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
	// Scenario: Class raised - a major version with the audit record's request id.
	if code, _ := e.do("POST", "/v1/objects/class", alice, `{"object":"`+obj+`","class":"personal"}`); code != 200 {
		t.Fatalf("raise: %d", code)
	}
	// Anyone who holds BROWSE lists the versions.
	code, out = e.do("GET", "/v1/catalog/objects/"+obj+"/versions", bob, "")
	vs, _ := out["versions"].([]any)
	if code != 200 || len(vs) != 2 {
		t.Fatalf("%d %v", code, out)
	}
	v1, v2 := vs[0].(map[string]any), vs[1].(map[string]any)
	if v1["number"] != "1.1" || v1["actor"] != "user:alice" || v1["time"] == "" || len(v1["changes"].([]any)) != 2 || v2["number"] != "2.0" {
		t.Fatalf("%v / %v", v1, v2)
	}
	change := v1["changes"].([]any)[0].(map[string]any)
	if change["field"] != "description" || change["old"] != "Customer orders" || change["new"] != "Orders of customers" {
		t.Fatalf("the version shows the field, the old text and the new text: %v", change)
	}
	recs := e.audit(audit.Filter{Action: "object.class_change"})
	if len(recs) != 1 || recs[0].RequestID == "" || recs[0].RequestID != v2["request_id"] {
		t.Fatalf("%+v vs %v", recs, v2["request_id"])
	}
	// Scenario: Compare.
	code, out = e.do("GET", "/v1/catalog/objects/"+obj+"/versions/compare?from=1.0&to=2.0", bob, "")
	if code != 200 || len(out["changes"].([]any)) != 3 {
		t.Fatalf("description, tag and class differ, each listed once: %d %v", code, out)
	}
	if code, _ := e.do("GET", "/v1/catalog/objects/"+obj+"/versions/compare?from=1.0&to=7.7", bob, ""); code != http.StatusBadRequest {
		t.Fatalf("%d", code)
	}
	// Without BROWSE the history answers like a missing object.
	mallory := tok("mallory")
	for _, path := range []string{"/versions", "/versions/compare?from=1.0&to=2.0"} {
		a, _ := e.do("GET", "/v1/catalog/objects/"+obj+path, mallory, "")
		b, _ := e.do("GET", "/v1/catalog/objects/tpch.tiny.missing"+path, bob, "")
		if a != http.StatusNotFound || b != http.StatusNotFound {
			t.Errorf("%s: %d %d", path, a, b)
		}
	}
	// Scenario: Attempt to rewrite history.
	for _, c := range [][2]string{{"DELETE", "/versions"}, {"PUT", "/versions/1.1"}, {"POST", "/versions"}, {"PATCH", "/versions/2.0/changes"}} {
		if code, _ := e.do(c[0], "/v1/catalog/objects/"+obj+c[1], alice, `{}`); code != http.StatusMethodNotAllowed {
			t.Errorf("%v: %d", c, code)
		}
	}
	if code, _ := e.do("DELETE", "/v1/catalog/objects/bad name/versions", "", ""); code != http.StatusMethodNotAllowed {
		t.Fatalf("%d", code)
	}
	attempts := e.audit(audit.Filter{Action: "object.version_modify_attempt"})
	if len(attempts) != 5 || attempts[0].Actor != "user:alice" || attempts[0].Object != obj || attempts[4].Actor != "anonymous" || attempts[4].Object != "(invalid name)" {
		t.Fatalf("%+v", attempts)
	}
	if code, out := e.do("GET", "/v1/catalog/objects/"+obj+"/versions", bob, ""); code != 200 || len(out["versions"].([]any)) != 2 {
		t.Fatal("the history is unchanged")
	}
	// The object page offers the new actions to the owner.
	_, page := e.do("GET", "/v1/catalog/objects/"+obj, alice, "")
	if len(page["actions"].([]any)) != 5 || page["tag_dictionary"] == nil || page["comment"] != "Orders of customers" {
		t.Fatalf("%v", page)
	}
	// The store cannot be written: saves are refused and the history is unavailable.
	_ = e.rt.Audit.Close()
	if code, _ := e.do("POST", "/v1/objects/edit", alice, `{"object":"`+obj+`","description":"y"}`); code != http.StatusServiceUnavailable {
		t.Fatalf("edit: %d", code)
	}
	if code, _ := e.do("POST", "/v1/objects/class", alice, `{"object":"`+obj+`","class":"confidential"}`); code != http.StatusServiceUnavailable {
		t.Fatalf("class: %d", code)
	}
	for _, path := range []string{"/versions", "/versions/compare?from=1.0&to=2.0"} {
		if code, _ := e.do("GET", "/v1/catalog/objects/"+obj+path, bob, ""); code != http.StatusServiceUnavailable {
			t.Errorf("%s: %d", path, code)
		}
	}
}

// Requirement: Change requests, over HTTP and through a restart.
func TestChangeRequestRoutes(t *testing.T) {
	p := testenv.NewOIDCProvider(t)
	e, _ := signInEnv(t, p, "")
	tok := func(user string) string {
		return p.Token(t, map[string]any{"sub": "u-" + user, "preferred_username": user})
	}
	alice, bob, carol, mallory := tok("alice"), tok("bob"), tok("carol"), tok("mallory")
	const obj = "tpch.tiny.orders"
	file := func(who, body string) (int, map[string]any) { return e.do("POST", "/v1/requests", who, body) }

	// Scenario: Reader proposes a description.
	code, r1 := file(bob, `{"object":"`+obj+`","field":"description","value":"Orders placed by customers","reason":"The old text is vague"}`)
	if code != http.StatusCreated || r1["status"] != "open" || r1["requester"] != "user:bob" || r1["assignee"] != "user:alice" || r1["base"] != "Customer orders" {
		t.Fatalf("%d %v", code, r1)
	}
	id1 := fmt.Sprint(int(r1["id"].(float64)))
	// Scenario: Tag outside the dictionary - refused when it is filed. Other malformed requests too.
	for name, body := range map[string]string{
		"tag value":  `{"object":"` + obj + `","field":"tag:domain","value":"marketing","reason":"x"}`,
		"tag key":    `{"object":"` + obj + `","field":"tag:colour","value":"red","reason":"x"}`,
		"no reason":  `{"object":"` + obj + `","field":"description","value":"y","reason":" "}`,
		"field":      `{"object":"` + obj + `","field":"data_class","value":"public","reason":"x"}`,
		"same value": `{"object":"` + obj + `","field":"description","value":"Customer orders","reason":"x"}`,
		"junk":       `[`,
	} {
		if code, _ := file(bob, body); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
	// Without BROWSE the object does not exist for the requester.
	if code, _ := file(mallory, `{"object":"`+obj+`","field":"description","value":"y","reason":"x"}`); code != http.StatusNotFound {
		t.Fatalf("%d", code)
	}
	// Scenario: Someone else's request - neither the owner nor a holder of MODIFY; and never the requester.
	for who, tokn := range map[string]string{"carol": carol, "bob": bob} {
		if code, _ := e.do("POST", "/v1/requests/"+id1+"/approve", tokn, ""); code != http.StatusForbidden {
			t.Errorf("%s approves: %d", who, code)
		}
	}
	if code, _ := e.do("POST", "/v1/requests/"+id1+"/reject", carol, `{"reason":"no"}`); code != http.StatusForbidden {
		t.Fatalf("%d", code)
	}
	if recs := e.audit(audit.Filter{Action: "request.approve_refused"}); len(recs) != 2 {
		t.Fatalf("refusals are recorded: %+v", recs)
	}
	// The owner approves: the description changes, the version names both people.
	code, done := e.do("POST", "/v1/requests/"+id1+"/approve", alice, "")
	if code != 200 || done["status"] != "approved" || done["decided_by"] != "user:alice" {
		t.Fatalf("%d %v", code, done)
	}
	if res, _ := e.rt.Objects.Get(obj); res.Comment != "Orders placed by customers" {
		t.Fatalf("%+v", res)
	}
	_, hist := e.do("GET", "/v1/catalog/objects/"+obj+"/versions", bob, "")
	v := hist["versions"].([]any)[0].(map[string]any)
	if v["actor"] != "user:alice" || v["requester"] != "user:bob" || v["number"] != "1.1" {
		t.Fatalf("the version names the owner as author and the reader as requester: %v", v)
	}
	if code, _ := e.do("POST", "/v1/requests/"+id1+"/approve", alice, ""); code != http.StatusConflict {
		t.Fatalf("a closed request is not decided twice: %d", code)
	}
	// Scenario: Rejected - the object is unchanged and the requester sees the reason.
	_, r2 := file(bob, `{"object":"`+obj+`","field":"tag:domain","value":"sales","reason":"It belongs to sales"}`)
	id2 := fmt.Sprint(int(r2["id"].(float64)))
	if code, _ := e.do("POST", "/v1/requests/"+id2+"/reject", alice, `{"reason":""}`); code != http.StatusBadRequest {
		t.Fatalf("a rejection needs a reason: %d", code)
	}
	if code, out := e.do("POST", "/v1/requests/"+id2+"/reject", alice, `{"reason":"Not a sales table"}`); code != 200 || out["status"] != "rejected" {
		t.Fatalf("%d %v", code, out)
	}
	_, list := e.do("GET", "/v1/catalog/objects/"+obj+"/requests", bob, "")
	rs := list["requests"].([]any)
	if len(rs) != 2 || rs[0].(map[string]any)["decision_reason"] != "Not a sales table" || rs[0].(map[string]any)["current"] != nil {
		t.Fatalf("%v", rs)
	}
	if res, _ := e.rt.Objects.Get(obj); len(res.Tags) != 0 {
		t.Fatalf("%+v", res)
	}
	// Scenario: Object changed meanwhile.
	_, r3 := file(bob, `{"object":"`+obj+`","field":"description","value":"Third text","reason":"Better"}`)
	id3 := fmt.Sprint(int(r3["id"].(float64)))
	if code, _ := e.do("POST", "/v1/objects/edit", alice, `{"object":"`+obj+`","description":"Changed by the owner"}`); code != 200 {
		t.Fatal(code)
	}
	code, stale := e.do("POST", "/v1/requests/"+id3+"/approve", alice, "")
	sr, _ := stale["request"].(map[string]any)
	if code != http.StatusConflict || sr["current"] != "Changed by the owner" || sr["value"] != "Third text" || sr["status"] != "open" {
		t.Fatalf("the refusal shows the current and the proposed value: %d %v", code, stale)
	}
	// The requester withdraws; nobody else can.
	if code, _ := e.do("POST", "/v1/requests/"+id3+"/withdraw", alice, ""); code != http.StatusForbidden {
		t.Fatalf("%d", code)
	}
	if code, out := e.do("POST", "/v1/requests/"+id3+"/withdraw", bob, ""); code != 200 || out["status"] != "withdrawn" {
		t.Fatalf("%d %v", code, out)
	}
	// Unknown requests, unknown decisions, and people who may not see the object.
	for _, path := range []string{"/v1/requests/999/approve", "/v1/requests/x/approve", "/v1/requests/" + id1 + "/escalate"} {
		if code, _ := e.do("POST", path, alice, ""); code != http.StatusNotFound {
			t.Errorf("%s: %d", path, code)
		}
	}
	if code, _ := e.do("POST", "/v1/requests/"+id1+"/approve", mallory, ""); code != http.StatusNotFound {
		t.Fatalf("%d", code)
	}
	if code, _ := e.do("GET", "/v1/catalog/objects/"+obj+"/requests", mallory, ""); code != http.StatusNotFound {
		t.Fatalf("%d", code)
	}
	// Removing a tag can be requested too, and an approved removal removes it.
	if code, _ := e.do("POST", "/v1/objects/edit", alice, `{"object":"`+obj+`","tags":{"domain":"sales"}}`); code != 200 {
		t.Fatal(code)
	}
	_, r4 := file(bob, `{"object":"`+obj+`","field":"tag:domain","reason":"Not sales after all"}`)
	if code, _ := e.do("POST", "/v1/requests/"+fmt.Sprint(int(r4["id"].(float64)))+"/approve", alice, ""); code != 200 {
		t.Fatalf("%d", code)
	}
	if res, _ := e.rt.Objects.Get(obj); len(res.Tags) != 0 {
		t.Fatalf("%+v", res)
	}
	// Without the database nothing is filed or listed.
	_ = e.rt.Audit.Close()
	if code, _ := file(bob, `{"object":"`+obj+`","field":"description","value":"z","reason":"x"}`); code != http.StatusServiceUnavailable {
		t.Fatalf("%d", code)
	}
	if code, _ := e.do("GET", "/v1/catalog/objects/"+obj+"/requests", bob, ""); code != http.StatusServiceUnavailable {
		t.Fatalf("%d", code)
	}
	if code, _ := e.do("POST", "/v1/requests/"+id1+"/approve", alice, ""); code != http.StatusServiceUnavailable {
		t.Fatalf("%d", code)
	}
}

// Change rules: one answer on every path, the deciding rule in the audit log, a failing
// rule set refused at reload.
func TestChangeRulesDecideWhatAppliesAndWhatWaits(t *testing.T) {
	e := newEnv(t)
	const obj = "tpch.tiny.orders"
	owner := model.Principal{ID: "alice", Kind: model.KindUser}
	if err := e.rt.Grants.Grant(owner, obj, "user:carol", grants.Modify); err != nil {
		t.Fatal(err)
	}
	alice, carol := e.token("user:alice"), e.token("user:carol")
	outcomes := func(tok string) map[string]string {
		t.Helper()
		code, page := e.do("GET", "/v1/catalog/objects/"+obj, tok, "")
		if code != 200 {
			t.Fatalf("%d %v", code, page)
		}
		out := map[string]string{}
		for _, a := range page["actions"].([]any) {
			m := a.(map[string]any)
			if o, _ := m["outcome"].(string); o != "" {
				out[m["action"].(string)] = strings.TrimSpace(o + " " + fmt.Sprint(m["approver"]))
			}
		}
		return out
	}
	edit := func(tok, body string) (int, map[string]any) {
		return e.do("POST", "/v1/objects/edit", tok, `{"object":"`+obj+`",`+body+`}`)
	}
	class := func(tok, to string) (int, map[string]any) {
		return e.do("POST", "/v1/objects/class", tok, `{"object":"`+obj+`","class":"`+to+`"}`)
	}

	// The allowed-actions answer says what each action would do: a description applies,
	// a tag and a class wait for security, and a member of security makes them alone.
	if got := outcomes(carol); got["edit_description"] != "apply <nil>" || got["change_tags"] != "wait security" || got["change_class"] != "wait security" || len(got) != 3 {
		t.Fatalf("%v", got)
	}
	if got := outcomes(alice); got["change_tags"] != "apply <nil>" || got["change_class"] != "apply <nil>" {
		t.Fatalf("alice is in the security group: %v", got)
	}
	// Scenario: Small change by a permitted person - applies and is audited with the rule.
	if code, out := edit(carol, `"description":"Orders of customers"`); code != 200 || out["changed"] != true || out["waiting"] != nil {
		t.Fatalf("%d %v", code, out)
	}
	if recs := e.audit(audit.Filter{Action: "object.edit"}); len(recs) != 1 || !strings.Contains(string(recs[0].Details), "rule direct-edits") {
		t.Fatalf("%+v", recs)
	}
	// Scenario: the owner raises a class - here a holder of MODIFY: it waits for security.
	code, out := class(carol, "personal")
	waiting, _ := out["waiting"].([]any)
	if code != http.StatusAccepted || out["applied"] != false || len(waiting) != 1 || waiting[0].(map[string]any)["approver"] != "security" || waiting[0].(map[string]any)["rule"] != "(raising a class waits for security)" {
		t.Fatalf("%d %v", code, out)
	}
	if res, _ := e.rt.Objects.Get(obj); res.DataClass == "personal" {
		t.Fatalf("nothing is applied while it waits: %+v", res)
	}
	first := fmt.Sprint(int(waiting[0].(map[string]any)["id"].(float64)))
	if code, _ := e.do("POST", "/v1/requests/"+first+"/approve", carol, ""); code != http.StatusForbidden {
		t.Fatalf("%d", code)
	}
	if code, done := e.do("POST", "/v1/requests/"+first+"/approve", alice, ""); code != 200 || done["current"] != "personal" {
		t.Fatalf("%d %v", code, done)
	}
	if code, out := class(alice, "personal"); code != 200 || out["applied"] != true {
		t.Fatalf("the same class again is not an error: %d %v", code, out)
	}
	if recs := e.audit(audit.Filter{Action: "object.class_change"}); len(recs) != 1 {
		t.Fatalf("%+v", recs)
	}

	// Scenario: High-class object - a description now waits too, and the page says for whom.
	if got := outcomes(carol); got["edit_description"] != "wait security" || got["change_tags"] != "wait security" || got["change_class"] != "wait security" {
		t.Fatalf("%v", got)
	}
	code, out = edit(carol, `"description":"Personal orders","tags":{"domain":"sales"}`)
	waiting, _ = out["waiting"].([]any)
	if code != http.StatusAccepted || out["changed"] != false || len(waiting) != 2 {
		t.Fatalf("%d %v", code, out)
	}
	w := waiting[0].(map[string]any)
	if w["approver"] != "security" || w["assignee"] != "group:security" || w["rule"] != "sensitive-objects" || w["requester"] != "user:carol" || w["field"] != "description" {
		t.Fatalf("%v", w)
	}
	if tag := waiting[1].(map[string]any); tag["rule"] != "(a governed tag waits for security)" || tag["approver"] != "security" {
		t.Fatalf("%v", tag)
	}
	if res, _ := e.rt.Objects.Get(obj); res.Comment != "Orders of customers" || len(res.Tags) != 0 {
		t.Fatalf("nothing is applied while it waits: %+v", res)
	}
	id := fmt.Sprint(int(w["id"].(float64)))
	// A holder of MODIFY is not security; alice is.
	if code, _ := e.do("POST", "/v1/requests/"+id+"/approve", carol, ""); code != http.StatusForbidden {
		t.Fatalf("%d", code)
	}
	_, list := e.do("GET", "/v1/catalog/objects/"+obj+"/requests", alice, "")
	if rs := list["requests"].([]any); len(rs) != 3 || rs[0].(map[string]any)["may_decide"] != true || rs[0].(map[string]any)["may_withdraw"] != nil {
		t.Fatalf("%v", rs)
	}
	if code, done := e.do("POST", "/v1/requests/"+id+"/approve", alice, ""); code != 200 || done["status"] != "approved" {
		t.Fatalf("%d %v", code, done)
	}
	code, out = class(carol, "restricted")
	waiting, _ = out["waiting"].([]any)
	if code != http.StatusAccepted || out["applied"] != false || len(waiting) != 1 || waiting[0].(map[string]any)["field"] != "data_class" {
		t.Fatalf("%d %v", code, out)
	}
	cid := fmt.Sprint(int(waiting[0].(map[string]any)["id"].(float64)))
	if code, done := e.do("POST", "/v1/requests/"+cid+"/approve", alice, ""); code != 200 || done["current"] != "restricted" {
		t.Fatalf("%d %v", code, done)
	}
	_, hist := e.do("GET", "/v1/catalog/objects/"+obj+"/versions", carol, "")
	vs := hist["versions"].([]any)
	if last := vs[len(vs)-1].(map[string]any); last["actor"] != "user:alice" || last["requester"] != "user:carol" || last["number"] != "3.0" {
		t.Fatalf("%v", last)
	}
	// Scenario: a security member changes a class or a tag - alone and at once.
	if code, out := edit(alice, `"tags":{"domain":"finance"}`); code != 200 || out["changed"] != true || out["waiting"] != nil {
		t.Fatalf("%d %v", code, out)
	}
	if res, _ := e.rt.Objects.Get(obj); res.Tags["domain"] != "finance" {
		t.Fatalf("%+v", res)
	}

	// Scenario: Failing test - the reload is refused and the previous set stays in force.
	path := e.rt.Config.Path(e.rt.Config.Files.ChangeRules)
	src, _ := os.ReadFile(path)
	active := e.rt.ChangeRules.Current().Version()
	for who, tok := range map[string]string{"nobody": "", "a user": alice} {
		if code, _ := e.do("POST", "/v1/change-rules/reload", tok, ""); code == 200 {
			t.Fatalf("%s reloads the rules", who)
		}
	}
	_ = os.WriteFile(path, []byte(strings.Replace(string(src), "expect: {outcome: apply, rule: direct-edits}", "expect: {outcome: refuse}", 1)), 0o600)
	code, out = e.do("POST", "/v1/change-rules/reload", adminToken, "")
	if code != http.StatusUnprocessableEntity || out["applied"] != false || out["active"] != active || !strings.Contains(out["error"].(string), "a description of ordinary data applies at once") {
		t.Fatalf("%d %v", code, out)
	}
	// Scenario: Rule tries to relax the floor - refused with a message naming the rule.
	_ = os.WriteFile(path, []byte(strings.Replace(string(src), "actions: [description]\n    actor: {kinds: [person]}", "actions: [description, tag]\n    actor: {kinds: [person]}", 1)), 0o600)
	code, out = e.do("POST", "/v1/change-rules/reload", adminToken, "")
	if code != http.StatusUnprocessableEntity || !strings.Contains(out["error"].(string), `rule "direct-edits" relaxes a built-in rule`) || e.rt.ChangeRules.Current().Version() != active {
		t.Fatalf("%d %v", code, out)
	}
	if recs := e.audit(audit.Filter{Action: "change_rules.apply"}); len(recs) != 3 || recs[0].Decision != "allow" || recs[2].Decision != "deny" {
		t.Fatalf("the load and both refusals are recorded: %+v", recs)
	}
	// A set that refuses a change: the save is refused, says it was a rule, and is recorded.
	frozen := strings.Replace(string(src), "rules:\n", "rules:\n  - {name: frozen, actions: [description], classes: [restricted], outcome: refuse}\n", 1) +
		"  - name: frozen\n    change: {action: description, class: restricted, actor: {kind: person}}\n    expect: {outcome: refuse, rule: frozen}\n"
	_ = os.WriteFile(path, []byte(frozen), 0o600)
	if code, out := e.do("POST", "/v1/change-rules/reload", adminToken, ""); code != 200 || out["applied"] != true || out["version"] == active {
		t.Fatalf("%d %v", code, out)
	}
	if got := outcomes(alice); got["edit_description"] != "refuse <nil>" {
		t.Fatalf("%v", got)
	}
	if code, out := edit(alice, `"description":"x"`); code != http.StatusForbidden || out["refused_by_rule"] != true || !strings.Contains(out["error"].(string), "frozen") {
		t.Fatalf("%d %v", code, out)
	}
	if recs := e.audit(audit.Filter{Action: "object.edit_refused"}); len(recs) != 1 || !strings.Contains(string(recs[0].Details), "rule frozen") {
		t.Fatalf("%+v", recs)
	}
	// Lowering goes to the security review, as before; alice is security, so it applies.
	if code, out := class(carol, "internal"); code != http.StatusAccepted || out["waiting"] == nil {
		t.Fatalf("%d %v", code, out)
	}
	// Without MODIFY the answer is the same as before the rules existed.
	if code, out := edit(e.token("user:bob"), `"description":"x"`); code != http.StatusForbidden || out["refused_by_rule"] != nil {
		t.Fatalf("%d %v", code, out)
	}
}

func TestWithoutARuleFileTheBuiltInRulesApply(t *testing.T) {
	e := newEnv(t, "  change_rules: change-rules.yaml", "  # change_rules: change-rules.yaml")
	if v := e.rt.ChangeRules.Current().Version(); v != "built-in" {
		t.Fatal(v)
	}
	if code, out := e.do("POST", "/v1/change-rules/reload", adminToken, ""); code != http.StatusUnprocessableEntity || out["active"] != "built-in" {
		t.Fatalf("%d %v", code, out)
	}
	alice := e.token("user:alice")
	if code, out := e.do("POST", "/v1/objects/edit", alice, `{"object":"tpch.tiny.orders","description":"New"}`); code != 200 || out["changed"] != true {
		t.Fatalf("%d %v", code, out)
	}
}

// Description export and import with a trial run.
func TestDescriptionsExportAndImport(t *testing.T) {
	e := newEnv(t, "admin_token_env: OSTROG_ADMIN_TOKEN", "admin_token_env: OSTROG_ADMIN_TOKEN\ndescriptions_import: {max_bytes: 400, max_rows: 3}")
	alice, bob := e.token("user:alice"), e.token("user:bob")
	raw := func(method, path, tok, body string) (int, string, http.Header) {
		t.Helper()
		req, _ := http.NewRequest(method, e.srv.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), resp.Header
	}
	code, csv, hdr := raw("GET", "/v1/catalog/schemas/tpch.tiny/descriptions", bob, "")
	if code != 200 || !strings.HasPrefix(csv, "object,column,description\n") || !strings.Contains(csv, "tpch.tiny.orders,,Customer orders\n") ||
		hdr.Get("Content-Type") != "text/csv; charset=utf-8" || hdr.Get("Content-Disposition") != `attachment; filename="descriptions-tpch.tiny.csv"` || hdr.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("%d %s %v", code, csv, hdr)
	}
	if code, _, _ := raw("GET", "/v1/catalog/schemas/main.hr/descriptions", bob, ""); code != http.StatusNotFound {
		t.Fatalf("a schema the person sees nothing of: %d", code)
	}
	if code, _ := e.do("GET", "/v1/catalog/schemas/tpch.tiny/descriptions", "", ""); code != http.StatusUnauthorized {
		t.Fatal(code)
	}
	file := "object,column,description,data_class\ntpch.tiny.orders,,Orders of customers,public\ntpch.tiny.orders,orderkey,The key,\ntpch.tiny.nope,,x,\n"
	// Scenario: Trial run - the default; nothing is written.
	code, out := e.do("POST", "/v1/descriptions/import", alice, file)
	rows, _ := out["rows"].([]any)
	if code != 200 || out["trial"] != true || len(rows) != 3 || rows[0].(map[string]any)["outcome"] != "would_change" || rows[2].(map[string]any)["reason"] != "not_found" ||
		fmt.Sprint(out["ignored_columns"]) != "[data_class]" {
		t.Fatalf("%d %v", code, out)
	}
	if res, _ := e.rt.Objects.Get("tpch.tiny.orders"); res.Comment != "Customer orders" {
		t.Fatalf("%+v", res)
	}
	// Scenario: Mixed rights - bob may see the objects but not change them.
	code, out = e.do("POST", "/v1/descriptions/import?apply=true", bob, file)
	if code != 200 || out["counts"].(map[string]any)["refused"] != float64(3) {
		t.Fatalf("%d %v", code, out)
	}
	code, out = e.do("POST", "/v1/descriptions/import?apply=true", alice, file)
	if code != 200 || out["trial"] != false || out["counts"].(map[string]any)["changed"] != float64(2) {
		t.Fatalf("%d %v", code, out)
	}
	res, _ := e.rt.Objects.Get("tpch.tiny.orders")
	if res.Comment != "Orders of customers" || res.DataClass != "internal" || res.Columns[0].Comment != "The key" {
		t.Fatalf("%+v", res)
	}
	// The applied rows are versions and audit records; the page shows the column's description.
	_, hist := e.do("GET", "/v1/catalog/objects/tpch.tiny.orders/versions", alice, "")
	if vs := hist["versions"].([]any); len(vs) != 2 || vs[1].(map[string]any)["changes"].([]any)[0].(map[string]any)["field"] != "column:orderkey" {
		t.Fatalf("%v", hist)
	}
	if recs := e.audit(audit.Filter{Action: "object.edit"}); len(recs) != 2 {
		t.Fatalf("%+v", recs)
	}
	if recs := e.audit(audit.Filter{Action: "descriptions.import"}); len(recs) != 3 {
		t.Fatalf("%+v", recs)
	}
	_, page := e.do("GET", "/v1/catalog/objects/tpch.tiny.orders", alice, "")
	if page["columns"].([]any)[0].(map[string]any)["comment"] != "The key" {
		t.Fatalf("%v", page["columns"])
	}
	// Scenario: File over the limit - by size and by row count.
	if code, _ := e.do("POST", "/v1/descriptions/import", alice, "object,description\n"+strings.Repeat("x", 400)); code != http.StatusRequestEntityTooLarge {
		t.Fatal(code)
	}
	if code, _ := e.do("POST", "/v1/descriptions/import?apply=true", alice, "object,description\na,1\nb,2\nc,3\nd,4\n"); code != http.StatusRequestEntityTooLarge {
		t.Fatal(code)
	}
	if code, _ := e.do("POST", "/v1/descriptions/import", alice, "name,text\n"); code != http.StatusBadRequest {
		t.Fatal(code)
	}
	// Scenario: Audit storage is down - no row is applied.
	_ = e.rt.Audit.Close()
	code, out = e.do("POST", "/v1/descriptions/import?apply=true", alice, "object,description\ntpch.tiny.orders,Third\n")
	if res, _ := e.rt.Objects.Get("tpch.tiny.orders"); code != http.StatusServiceUnavailable || res.Comment != "Orders of customers" {
		t.Fatalf("%d %v %+v", code, out, res)
	}
}

// Adding data: upload into a schema, read it back, and the refusals.
func TestUploadAndDownload(t *testing.T) {
	e := newEnv(t, "admin_token_env: OSTROG_ADMIN_TOKEN", "admin_token_env: OSTROG_ADMIN_TOKEN\nuploads: {dir: uploaded, max_bytes: 64, extensions: [csv, txt]}")
	alice, bob, dave := e.token("user:alice"), e.token("user:bob"), e.token("user:dave")
	if err := e.rt.Grants.Grant(model.Principal{ID: "alice", Kind: model.KindUser}, "main.web", "user:bob", grants.CreateVolume); err != nil {
		t.Fatal(err)
	}
	code, cfg := e.do("GET", "/v1/uploads/config", bob, "")
	if code != 200 || cfg["enabled"] != true || cfg["max_bytes"] != float64(64) || fmt.Sprint(cfg["extensions"]) != "[csv txt]" || len(cfg["classes"].([]any)) != 5 {
		t.Fatalf("%d %v", code, cfg)
	}
	// Scenario: Upload into an allowed space.
	code, f := e.do("POST", "/v1/uploads?schema=main.web&file=Top%20pages.csv&description=Most%20read", bob, "page,views\n/,10\n")
	if code != http.StatusCreated || f["object"] != "main.web.Top_pages" || f["owner"] != "user:bob" || f["size"] != float64(16) || f["version"] != float64(1) || len(f) != 7 {
		t.Fatalf("%d %v", code, f)
	}
	if recs := e.audit(audit.Filter{Action: "upload.create"}); len(recs) != 1 || recs[0].Actor != "user:bob" || !strings.Contains(string(recs[0].Details), "web-upload") {
		t.Fatalf("%+v", recs)
	}
	// The object's page: a file, its facts, owned by the uploader, who may download and edit it.
	code, page := e.do("GET", "/v1/catalog/objects/main.web.Top_pages", bob, "")
	file, _ := page["file"].(map[string]any)
	if code != 200 || page["type"] != "file" || page["owner"] != "user:bob" || page["data_class"] != "public" || page["comment"] != "Most read" || file["file_name"] != "Top pages.csv" {
		t.Fatalf("%d %v", code, page)
	}
	allowed := map[string]bool{}
	for _, a := range page["actions"].([]any) {
		allowed[a.(map[string]any)["action"].(string)] = a.(map[string]any)["allowed"] == true
	}
	if !allowed["download"] || !allowed["delete"] || !allowed["edit_description"] || len(allowed) != 7 {
		t.Fatalf("%v", allowed)
	}
	req, _ := http.NewRequest("GET", e.srv.URL+"/v1/files/main.web.Top_pages", nil)
	req.Header.Set("Authorization", "Bearer "+dave) // staff reads main.web
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "page,views\n/,10\n" || resp.Header.Get("Content-Type") != "application/octet-stream" ||
		resp.Header.Get("Content-Disposition") != `attachment; filename="Top pages.csv"` || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("%d %q %v", resp.StatusCode, body, resp.Header)
	}
	if recs := e.audit(audit.Filter{Action: "upload.read"}); len(recs) != 1 || recs[0].Actor != "user:dave" {
		t.Fatalf("%+v", recs)
	}
	// It is in the catalog search like any other object.
	if code, found := e.do("GET", "/v1/catalog/search?q=Top_pages", dave, ""); code != 200 || found["total"] != float64(1) {
		t.Fatalf("%d %v", code, found)
	}
	for name, c := range map[string]struct {
		tok, query, body string
		want             int
	}{
		// Scenario: Class above the schema's limit.
		"class above the limit": {bob, "schema=main.web&file=a.csv&class=internal", "x", http.StatusBadRequest},
		// Scenario: No privilege in the space.
		"no privilege": {dave, "schema=main.web&file=a.csv", "x", http.StatusForbidden},
		"same name":    {bob, "schema=main.web&file=x.csv&name=Top_pages", "x", http.StatusConflict},
		"type":         {bob, "schema=main.web&file=a.exe", "x", http.StatusBadRequest},
		"too large":    {bob, "schema=main.web&file=big.csv", strings.Repeat("x", 65), http.StatusRequestEntityTooLarge},
		"no token":     {"", "schema=main.web&file=a.csv", "x", http.StatusUnauthorized},
	} {
		if code, out := e.do("POST", "/v1/uploads?"+c.query, c.tok, c.body); code != c.want {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	if recs := e.audit(audit.Filter{Action: "upload.refused"}); len(recs) != 1 || recs[0].Actor != "user:dave" {
		t.Fatalf("%+v", recs)
	}
	if code, _ := e.do("GET", "/v1/files/main.web.absent", bob, ""); code != http.StatusNotFound {
		t.Fatal(code)
	}
	if code, _ := e.do("GET", "/v1/files/tpch.tiny.orders", alice, ""); code != http.StatusNotFound {
		t.Fatalf("a table is not a file: %d", code)
	}
	// A personal file in a schema that allows it: a reader the policy denies gets no bytes.
	code, f = e.do("POST", "/v1/uploads?schema=main.hr&file=notes.txt", alice, "private")
	if code != http.StatusCreated || f["object"] != "main.hr.notes" {
		t.Fatalf("%d %v", code, f)
	}
	if res, _ := e.rt.Objects.Get("main.hr.notes"); res.DataClass != "personal" {
		t.Fatalf("the schema's default class: %+v", res)
	}
	if code, _ := e.do("GET", "/v1/files/main.hr.notes", bob, ""); code != http.StatusNotFound {
		t.Fatalf("%d", code)
	}
	// A restart: the files are objects again.
	cfg2, err := config.Load(e.rt.Config.Path("ostrog.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	_ = e.rt.Close()
	rt2, err := cfg2.Build(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rt2.Close()
	if res, ok := rt2.Objects.Get("main.web.Top_pages"); !ok || res.Type != "file" || rt2.Grants.Owner("main.web.Top_pages") != "user:bob" {
		t.Fatalf("%+v", res)
	}
}

func TestUploadsAreOffUntilConfigured(t *testing.T) {
	e := newEnv(t)
	alice := e.token("user:alice")
	if code, cfg := e.do("GET", "/v1/uploads/config", alice, ""); code != 200 || cfg["enabled"] != false || len(cfg) != 1 {
		t.Fatalf("%d %v", code, cfg)
	}
	if code, _ := e.do("POST", "/v1/uploads?schema=main.web&file=a.csv", alice, "x"); code != http.StatusNotFound {
		t.Fatal(code)
	}
	if code, _ := e.do("GET", "/v1/files/main.web.a", alice, ""); code != http.StatusNotFound {
		t.Fatal(code)
	}
}

// Deleting data: soft first, restore within the grace period, removal after it.
func TestDeleteRestoreAndRemovalOfAFile(t *testing.T) {
	e := newEnv(t, "admin_token_env: OSTROG_ADMIN_TOKEN", "admin_token_env: OSTROG_ADMIN_TOKEN\nuploads: {dir: uploaded, grace: 1h}")
	alice, bob, dave := e.token("user:alice"), e.token("user:bob"), e.token("user:dave")
	if err := e.rt.Grants.Grant(model.Principal{ID: "alice", Kind: model.KindUser}, "main.web", "user:bob", grants.CreateVolume); err != nil {
		t.Fatal(err)
	}
	if code, f := e.do("POST", "/v1/uploads?schema=main.web&file=pages.csv", bob, "a\n"); code != http.StatusCreated {
		t.Fatalf("%d %v", code, f)
	}
	const obj = "main.web.pages"
	may := func(tok string) bool {
		_, page := e.do("GET", "/v1/catalog/objects/"+obj, tok, "")
		for _, a := range page["actions"].([]any) {
			if a.(map[string]any)["action"] == "delete" {
				return a.(map[string]any)["allowed"] == true
			}
		}
		t.Fatal("no delete action")
		return false
	}
	if !may(bob) || !may(alice) || may(dave) {
		t.Fatal("the owner and a holder of MANAGE may delete")
	}
	// Scenario: Not the owner.
	if code, _ := e.do("DELETE", "/v1/files/"+obj, dave, ""); code != http.StatusForbidden {
		t.Fatal(code)
	}
	if recs := e.audit(audit.Filter{Action: "upload.delete_refused"}); len(recs) != 1 || recs[0].Actor != "user:dave" {
		t.Fatalf("%+v", recs)
	}
	// Scenario: Owner deletes.
	code, out := e.do("DELETE", "/v1/files/"+obj, bob, "")
	if code != 200 || out["deleted"] != true || out["purge_after"] == nil {
		t.Fatalf("%d %v", code, out)
	}
	for name, path := range map[string]string{"page": "/v1/catalog/objects/" + obj, "bytes": "/v1/files/" + obj} {
		if code, _ := e.do("GET", path, bob, ""); code != http.StatusNotFound {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code, found := e.do("GET", "/v1/catalog/search?q=pages", bob, ""); code != 200 || found["total"] != float64(0) {
		t.Fatalf("%d %v", code, found)
	}
	if recs := e.audit(audit.Filter{Action: "upload.delete"}); len(recs) != 1 || recs[0].Actor != "user:bob" {
		t.Fatalf("%+v", recs)
	}
	// The owner and the catalog's owner see it among the deleted; others do not.
	for tok, want := range map[string]int{bob: 1, alice: 1, dave: 0} {
		code, list := e.do("GET", "/v1/files/deleted", tok, "")
		if code != 200 || len(list["files"].([]any)) != want {
			t.Fatalf("%d %v", code, list)
		}
	}
	// Scenario: Restore within the grace period.
	if code, _ := e.do("POST", "/v1/files/"+obj+"/restore", dave, ""); code != http.StatusNotFound {
		t.Fatal(code)
	}
	if code, f := e.do("POST", "/v1/files/"+obj+"/restore", alice, ""); code != 200 || f["object"] != obj {
		t.Fatalf("%d %v", code, f)
	}
	if code, _ := e.do("GET", "/v1/catalog/objects/"+obj, dave, ""); code != 200 {
		t.Fatal(code)
	}
	// Scenario: Grace period ends.
	if code, _ := e.do("DELETE", "/v1/files/"+obj, bob, ""); code != 200 {
		t.Fatal(code)
	}
	e.rt.Uploads.SetClock(func() time.Time { return time.Now().Add(2 * time.Hour) })
	if code, _ := e.do("POST", "/v1/files/"+obj+"/restore", bob, ""); code != http.StatusGone {
		t.Fatal(code)
	}
	if err := e.rt.PurgeUploads(context.Background()); err != nil {
		t.Fatal(err)
	}
	if recs := e.audit(audit.Filter{Action: "upload.purge"}); len(recs) != 1 || recs[0].Actor != "ostrog" || recs[0].Object != obj {
		t.Fatalf("%+v", recs)
	}
	left, _ := os.ReadDir(e.rt.Config.Path("uploaded"))
	if len(left) != 0 {
		t.Fatalf("the bytes are gone: %v", left)
	}
	// Scenario: Audit storage is down - nothing is deleted.
	if code, _ := e.do("POST", "/v1/uploads?schema=main.web&file=other.csv", bob, "b\n"); code != http.StatusCreated {
		t.Fatal(code)
	}
	_ = e.rt.Audit.Close()
	if code, _ := e.do("DELETE", "/v1/files/main.web.other", bob, ""); code != http.StatusServiceUnavailable {
		t.Fatal(code)
	}
	if _, ok := e.rt.Objects.Get("main.web.other"); !ok {
		t.Fatal("still there")
	}
}

func TestDeletedFilesWithoutUploads(t *testing.T) {
	e := newEnv(t)
	alice := e.token("user:alice")
	if code, list := e.do("GET", "/v1/files/deleted", alice, ""); code != 200 || len(list["files"].([]any)) != 0 {
		t.Fatalf("%d %v", code, list)
	}
	if code, _ := e.do("DELETE", "/v1/files/main.web.a", alice, ""); code != http.StatusNotFound {
		t.Fatal(code)
	}
	if code, _ := e.do("POST", "/v1/files/main.web.a/restore", alice, ""); code != http.StatusNotFound {
		t.Fatal(code)
	}
	if err := e.rt.PurgeUploads(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// Requirement: Access explainer. The answer is the decision the policy service would
// give, with filters, masks, policies and reason, and no data is read for it.
func TestAccessExplainer(t *testing.T) {
	e := newEnv(t)
	alice, bob, dave := e.token("user:alice"), e.token("user:bob"), e.token("user:dave")
	ask := func(tok, body string) (int, map[string]any) { return e.do("POST", "/v1/explain", tok, body) }
	decision := func(out map[string]any) map[string]any { d, _ := out["decision"].(map[string]any); return d }

	// Any user about themselves, with or without naming themselves.
	for _, body := range []string{`{"object":"tpch.tiny.customer"}`, `{"principal":"user:bob","object":"tpch.tiny.customer"}`} {
		code, out := ask(bob, body)
		d := decision(out)
		if code != 200 || out["principal"] != "user:bob" || d["allow"] != true || d["row_filters"].([]any)[0] != "mktsegment = 'BUILDING'" || len(d["policies"].([]any)) == 0 {
			t.Fatalf("bob about bob: %d %v", code, out)
		}
	}
	if code, out := ask(dave, `{"object":"tpch.tiny.customer","columns":["name"]}`); code != 200 || decision(out)["allow"] != false || decision(out)["reason"] == "" {
		t.Fatalf("a denial is explained: %d %v", code, out)
	}
	// Scenario: Reader asks about someone else - refused, and the refusal is on record.
	for name, body := range map[string]string{
		"another user":      `{"principal":"user:carol","object":"tpch.tiny.customer"}`,
		"an agent":          `{"principal":"sp:research-agent","object":"tpch.tiny.customer"}`,
		"an agent for self": `{"principal":"sp:research-agent","on_behalf_of":"user:bob","object":"tpch.tiny.customer"}`,
	} {
		if code, out := ask(bob, body); code != http.StatusForbidden || out["decision"] != nil {
			t.Errorf("bob about %s: %d %v", name, code, out)
		}
	}
	if recs := e.audit(audit.Filter{Action: "access.explain_refused", Actor: "user:bob"}); len(recs) != 3 || recs[0].Decision != "deny" {
		t.Fatalf("%+v", recs)
	}
	// An object the caller may not see and one that does not exist answer alike.
	if _, err := e.rt.Objects.Register(model.Resource{Name: "main.hr.candidates", DataClass: "personal"}); err != nil {
		t.Fatal(err)
	}
	c1, o1 := ask(bob, `{"object":"main.hr.candidates"}`)
	c2, o2 := ask(bob, `{"object":"main.hr.nothing"}`)
	if c1 != http.StatusNotFound || c2 != http.StatusNotFound || o1["error"] != o2["error"] {
		t.Fatalf("%d %v / %d %v", c1, o1, c2, o2)
	}
	// An object owner about anyone on their own object, and on no other.
	if err := e.rt.Grants.TransferOwnership(mustUser(t, e, "alice"), "tpch.tiny.orders", "user:dave"); err != nil {
		t.Fatal(err)
	}
	if code, out := ask(dave, `{"principal":"user:bob","object":"tpch.tiny.orders"}`); code != 200 || decision(out)["allow"] != true {
		t.Fatalf("the owner about a reader: %d %v", code, out)
	}
	if code, _ := ask(dave, `{"principal":"user:bob","object":"tpch.tiny.customer"}`); code != http.StatusForbidden {
		t.Fatalf("an owner asks about another object: %d", code)
	}
	// Scenario: Agent acting for a user - security gets the decision for that pair.
	code, out := ask(alice, `{"principal":"sp:research-agent","on_behalf_of":"user:bob","object":"tpch.tiny.customer","columns":["address"]}`)
	if code != 200 || out["on_behalf_of"] != "user:bob" || decision(out)["allow"] != true || decision(out)["masks"].(map[string]any)["address"] != "'(hidden)'" {
		t.Fatalf("agent for bob: %d %v", code, out)
	}
	for name, body := range map[string]string{
		"unknown user":        `{"principal":"user:nobody","object":"tpch.tiny.nation"}`,
		"a group":             `{"principal":"group:staff","object":"tpch.tiny.nation"}`,
		"user for user":       `{"principal":"user:bob","on_behalf_of":"user:carol","object":"tpch.tiny.nation"}`,
		"unregistered object": `{"principal":"user:bob","object":"tpch.tiny.lineitem"}`,
	} {
		if code, out := ask(alice, body); code != 200 || decision(out)["allow"] != false || decision(out)["reason"] == "" {
			t.Errorf("security about %s: %d %v", name, code, out)
		}
	}
	// Only a signed-in person asks; a malformed question is refused.
	for name, tok := range map[string]string{"no token": "", "admin": adminToken, "agent": e.token("sp:research-agent")} {
		if code, _ := ask(tok, `{"object":"tpch.tiny.nation"}`); code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, code)
		}
	}
	many := `"` + strings.Repeat(`c","`, MaxExplainColumns+1) + `c"`
	for name, body := range map[string]string{"no object": `{}`, "bad name": `{"object":"orders"}`, "not json": `{`, "unknown field": `{"objekt":"x"}`,
		"too many columns": `{"object":"tpch.tiny.nation","columns":[` + many + `]}`, "long principal": `{"object":"tpch.tiny.nation","principal":"user:` + strings.Repeat("x", 400) + `"}`} {
		if code, _ := ask(alice, body); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
	// Each answer is on record with who was asked about and what the answer was.
	recs := e.audit(audit.Filter{Action: "access.explain", Actor: "user:alice", Object: "tpch.tiny.customer"})
	if len(recs) != 1 || recs[0].Decision != "allow" || len(recs[0].Policies) == 0 ||
		!strings.Contains(string(recs[0].Details), `"principal":"sp:research-agent"`) || !strings.Contains(string(recs[0].Details), `"on_behalf_of":"user:bob"`) || !strings.Contains(string(recs[0].Details), `"answer":"allow"`) {
		t.Fatalf("%+v", recs)
	}
	// Requirement: No audit, no action.
	_ = e.rt.Audit.Close()
	if code, out := ask(bob, `{"object":"tpch.tiny.customer"}`); code != http.StatusServiceUnavailable || out["decision"] != nil {
		t.Fatalf("an explanation without an audit record: %d %v", code, out)
	}
}

// Requirement: No admin token in the browser. Members of the operators group run the
// operator actions under their own sign-in; everyone else is refused and the refusal audited.
func TestOperatorsRole(t *testing.T) {
	e := newEnv(t)
	alice, bob, carol := e.token("user:alice"), e.token("user:bob"), e.token("user:carol")
	actions := []string{"/v1/policies/reload", "/v1/change-rules/reload", "/v1/identity/sync", "/v1/catalog/discover", "/v1/policies/validate"}

	// With no operators group configured nobody is an operator, not even security.
	for _, path := range actions {
		if code, _ := e.do("POST", path, alice, ""); code != http.StatusForbidden {
			t.Errorf("%s without an operators group: %d", path, code)
		}
	}
	if code, _ := e.do("GET", "/v1/policies", bob, ""); code != http.StatusForbidden {
		t.Fatalf("a reader lists the policies: %d", code)
	}
	if code, out := e.do("GET", "/v1/policies", alice, ""); code != 200 || out["version"] == "" || len(out["policies"].([]any)) == 0 || out["change_rules"] == nil {
		t.Fatalf("security reads the policies in force: %d %v", code, out)
	}

	e.rt.Config.OperatorsGroup = "sales-leads" // carol
	// Scenario: Operator reloads policies - it runs, and the audit record names that user.
	version := e.rt.Policies.Current().Version()
	if code, out := e.do("POST", "/v1/policies/reload", carol, ""); code != 200 || out["applied"] != true || out["version"] != version {
		t.Fatalf("%d %v", code, out)
	}
	if code, out := e.do("POST", "/v1/change-rules/reload", carol, ""); code != 200 || out["applied"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if code, out := e.do("POST", "/v1/identity/sync", carol, ""); code != 200 || out["failed"] != false {
		t.Fatalf("%d %v", code, out)
	}
	if code, out := e.do("POST", "/v1/catalog/discover", carol, ""); code != http.StatusBadGateway || out["error"] == nil {
		t.Fatalf("discovery without Unity Catalog says so: %d %v", code, out)
	}
	for _, action := range []string{"policy.reload_requested", "change_rules.reload_requested", "identity.sync_requested", "catalog.discovery_requested"} {
		if recs := e.audit(audit.Filter{Action: action}); len(recs) != 1 || recs[0].Actor != "user:carol" {
			t.Errorf("%s: %+v", action, recs)
		}
	}
	if code, out := e.do("GET", "/v1/policies", carol, ""); code != 200 || out["version"] != version {
		t.Fatalf("an operator reads the policies in force: %d %v", code, out)
	}
	// Scenario: Policy draft validated - the result is shown and the active set is unchanged.
	if code, out := e.do("POST", "/v1/policies/validate", carol, "policies: [{id: x"); code != 200 || out["valid"] != false || out["error"] == "" {
		t.Fatalf("%d %v", code, out)
	}
	src, _ := os.ReadFile(e.rt.Config.Path(e.rt.Config.Files.Policies))
	if code, out := e.do("POST", "/v1/policies/validate", carol, string(src)); code != 200 || out["valid"] != true || out["version"] != version {
		t.Fatalf("%d %v", code, out)
	}
	// Scenario: Reload fails its tests - the error comes with the version that stays in force.
	path := e.rt.Config.Path(e.rt.Config.Files.Policies)
	if err := os.WriteFile(path, []byte("policies: [{id: broken}]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := e.do("POST", "/v1/policies/reload", carol, ""); code != http.StatusUnprocessableEntity || out["applied"] != false || out["active"] != version || out["error"] == "" {
		t.Fatalf("%d %v", code, out)
	}
	if e.rt.Policies.Current().Version() != version {
		t.Fatal("a failed reload changed the policies")
	}
	// Scenario: Non-operator calls an operator action - refused and audited.
	before := len(e.audit(audit.Filter{Action: "operator.refused", Actor: "user:bob"}))
	for _, path := range actions {
		if code, _ := e.do("POST", path, bob, ""); code != http.StatusForbidden {
			t.Errorf("bob calls %s: %d", path, code)
		}
	}
	recs := e.audit(audit.Filter{Action: "operator.refused", Actor: "user:bob"})
	if len(recs)-before != len(actions) || recs[len(recs)-1].Decision != "deny" || !strings.Contains(string(recs[len(recs)-1].Details), "/v1/policies/validate") {
		t.Fatalf("%+v", recs)
	}
	// An agent is not a person, whatever its groups; the admin token still works.
	e.rt.Config.OperatorsGroup = "agents"
	if code, _ := e.do("POST", "/v1/identity/sync", e.token("sp:research-agent"), ""); code != http.StatusUnauthorized {
		t.Fatalf("an agent as operator: %d", code)
	}
	if code, _ := e.do("POST", "/v1/identity/sync", adminToken, ""); code != 200 {
		t.Fatalf("the admin token: %d", code)
	}
	if recs := e.audit(audit.Filter{Action: "identity.sync_requested", Actor: "admin"}); len(recs) != 1 {
		t.Fatalf("%+v", recs)
	}
	// Requirement: No audit, no action.
	_ = e.rt.Audit.Close()
	for _, path := range actions[:4] {
		if code, _ := e.do("POST", path, adminToken, ""); code != http.StatusServiceUnavailable {
			t.Errorf("%s without the audit log: %d", path, code)
		}
	}
}

// Requirement: deleting a file of the two highest classes waits for security.
func TestDeletingAProtectedFileWaitsForSecurity(t *testing.T) {
	e := newEnv(t, "admin_token_env: OSTROG_ADMIN_TOKEN", "admin_token_env: OSTROG_ADMIN_TOKEN\nuploads: {dir: uploaded, grace: 1h}")
	alice, bob, dave := e.token("user:alice"), e.token("user:bob"), e.token("user:dave")
	if err := e.rt.Grants.Grant(model.Principal{ID: "alice", Kind: model.KindUser}, "main.hr", "user:bob", grants.CreateVolume); err != nil {
		t.Fatal(err)
	}
	const obj = "main.hr.pages"
	upload := func() {
		t.Helper()
		if code, f := e.do("POST", "/v1/uploads?schema=main.hr&file=pages.csv", bob, "a\n"); code != http.StatusCreated {
			t.Fatalf("%d %v", code, f)
		}
	}
	upload()
	hint := func(tok string) string {
		t.Helper()
		_, page := e.do("GET", "/v1/catalog/objects/"+obj, tok, "")
		for _, a := range page["actions"].([]any) {
			if m := a.(map[string]any); m["action"] == "delete" {
				return strings.TrimSpace(fmt.Sprint(m["allowed"], " ", m["outcome"], " ", m["approver"]))
			}
		}
		return "no delete action"
	}
	// The page says what deleting would do: bob owns the file, alice owns the catalog
	// and is in the security group.
	if got := hint(bob); got != "true wait security" {
		t.Fatal(got)
	}
	if got := hint(alice); got != "true apply <nil>" {
		t.Fatal(got)
	}
	// Scenario: the owner deletes a file of the second-highest class - it stays and a request waits.
	code, out := e.do("DELETE", "/v1/files/"+obj, bob, "")
	w, _ := out["waiting"].(map[string]any)
	if code != http.StatusAccepted || out["deleted"] != false || w["field"] != "file_delete" || w["approver"] != "security" || w["requester"] != "user:bob" {
		t.Fatalf("%d %v", code, out)
	}
	if code, _ := e.do("GET", "/v1/catalog/objects/"+obj, bob, ""); code != 200 {
		t.Fatalf("the file stays: %d", code)
	}
	if recs := e.audit(audit.Filter{Action: "upload.delete"}); len(recs) != 0 {
		t.Fatalf("%+v", recs)
	}
	// Scenario: asked twice.
	id := fmt.Sprint(int(w["id"].(float64)))
	if code, again := e.do("DELETE", "/v1/files/"+obj, bob, ""); code != http.StatusAccepted || fmt.Sprint(int(again["waiting"].(map[string]any)["id"].(float64))) != id {
		t.Fatalf("%d %v", code, again)
	}
	// The request is in the security queue; the requester and others do not decide it.
	if code, q := e.do("GET", "/v1/reviews", alice, ""); code != 200 || len(q["reviews"].([]any)) != 1 {
		t.Fatalf("%d %v", code, q)
	}
	for _, tok := range []string{bob, dave} {
		if code, _ := e.do("POST", "/v1/requests/"+id+"/approve", tok, ""); code == 200 {
			t.Fatal("someone outside security approved a deletion")
		}
	}
	// Scenario: security rejects.
	if code, done := e.do("POST", "/v1/requests/"+id+"/reject", alice, `{"reason":"still needed"}`); code != 200 || done["status"] != "rejected" {
		t.Fatalf("%d %v", code, done)
	}
	if code, _ := e.do("GET", "/v1/catalog/objects/"+obj, bob, ""); code != 200 {
		t.Fatal(code)
	}
	// Scenario: security approves.
	_, out = e.do("DELETE", "/v1/files/"+obj, bob, "")
	id = fmt.Sprint(int(out["waiting"].(map[string]any)["id"].(float64)))
	if code, done := e.do("POST", "/v1/requests/"+id+"/approve", alice, ""); code != 200 || done["status"] != "approved" {
		t.Fatalf("%d %v", code, done)
	}
	if code, _ := e.do("GET", "/v1/catalog/objects/"+obj, bob, ""); code != http.StatusNotFound {
		t.Fatal(code)
	}
	recs := e.audit(audit.Filter{Action: "upload.delete"})
	if len(recs) != 1 || recs[0].Actor != "user:alice" || !strings.Contains(string(recs[0].Details), "approved by security for user:bob, request "+id) {
		t.Fatalf("%+v", recs)
	}
	if code, list := e.do("GET", "/v1/files/deleted", bob, ""); code != 200 || len(list["files"].([]any)) != 1 {
		t.Fatalf("%d %v", code, list)
	}
	if code, _ := e.do("POST", "/v1/files/"+obj+"/restore", bob, ""); code != 200 {
		t.Fatal(code)
	}
	// Scenario: a security member who may delete the file - at once.
	if code, out := e.do("DELETE", "/v1/files/"+obj, alice, ""); code != 200 || out["deleted"] != true || out["purge_after"] == nil {
		t.Fatalf("%d %v", code, out)
	}
}

// Requirement: an operator sets how long a deleted file can be restored.
func TestTheRestorePeriodSetting(t *testing.T) {
	off := newEnv(t)
	off.rt.Config.OperatorsGroup = "sales-leads"
	// Scenario: uploads are off.
	if code, _ := off.do("GET", "/v1/settings/uploads", off.token("user:carol"), ""); code != http.StatusNotFound {
		t.Fatal(code)
	}
	for _, m := range []string{"PUT", "DELETE"} {
		if code, _ := off.do(m, "/v1/settings/uploads", adminToken, `{"grace_days":3}`); code != http.StatusNotFound {
			t.Fatal(m, code)
		}
	}

	e := newEnv(t, "admin_token_env: OSTROG_ADMIN_TOKEN", "admin_token_env: OSTROG_ADMIN_TOKEN\nuploads: {dir: uploaded, grace: 48h}")
	e.rt.Config.OperatorsGroup = "sales-leads" // carol
	alice, bob, carol := e.token("user:alice"), e.token("user:bob"), e.token("user:carol")
	const path = "/v1/settings/uploads"
	// Scenario: not an operator - security is not one either; refused and recorded.
	for _, tok := range []string{alice, bob} {
		for _, m := range []string{"GET", "PUT", "DELETE"} {
			if code, _ := e.do(m, path, tok, `{"grace_days":3}`); code != http.StatusForbidden {
				t.Fatalf("%s: %d", m, code)
			}
		}
	}
	if code, _ := e.do("GET", path, "", ""); code != http.StatusUnauthorized {
		t.Fatal(code)
	}
	if recs := e.audit(audit.Filter{Action: "operator.refused"}); len(recs) != 6 {
		t.Fatalf("%+v", recs)
	}
	// The configuration's value applies until an operator stores one.
	code, out := e.do("GET", path, carol, "")
	if code != 200 || out["source"] != "configuration" || out["grace_seconds"] != float64(48*3600) || out["setting_days"] != nil || out["default_days"] != float64(30) || out["max_days"] != float64(365) {
		t.Fatalf("%d %v", code, out)
	}
	// Scenario: out of range.
	for _, body := range []string{`{"grace_days":0}`, `{"grace_days":366}`, `{"grace_days":1.5}`, `{}`, `{"days":3}`, `nonsense`} {
		if code, _ := e.do("PUT", path, carol, body); code != http.StatusBadRequest {
			t.Fatalf("%s: %d", body, code)
		}
	}
	// Scenario: an operator changes the period; the configuration file also sets one.
	code, out = e.do("PUT", path, carol, `{"grace_days":14}`)
	if code != 200 || out["source"] != "setting" || out["setting_days"] != float64(14) || out["configured_seconds"] != float64(48*3600) || out["changed_by"] != "user:carol" {
		t.Fatalf("%d %v", code, out)
	}
	recs := e.audit(audit.Filter{Action: "uploads.grace_change"})
	if len(recs) != 1 || recs[0].Actor != "user:carol" || !strings.Contains(string(recs[0].Details), "from 2 days (configuration) to 14 days") {
		t.Fatalf("%+v", recs)
	}
	// A file deleted now gets the new period.
	if err := e.rt.Grants.Grant(model.Principal{ID: "alice", Kind: model.KindUser}, "main.web", "user:bob", grants.CreateVolume); err != nil {
		t.Fatal(err)
	}
	if code, f := e.do("POST", "/v1/uploads?schema=main.web&file=pages.csv", bob, "a\n"); code != http.StatusCreated {
		t.Fatalf("%d %v", code, f)
	}
	code, out = e.do("DELETE", "/v1/files/main.web.pages", bob, "")
	until, _ := time.Parse(time.RFC3339, fmt.Sprint(out["purge_after"]))
	if left := time.Until(until); code != 200 || left < 13*24*time.Hour || left > 14*24*time.Hour {
		t.Fatalf("%d %v", code, out)
	}
	// The admin token changes it too.
	if code, out := e.do("PUT", path, adminToken, `{"grace_days":2}`); code != 200 || out["changed_by"] != "admin" {
		t.Fatalf("%d %v", code, out)
	}
	// Scenario: a file deleted before the change keeps its date.
	_, list := e.do("GET", "/v1/files/deleted", bob, "")
	if kept, _ := time.Parse(time.RFC3339, fmt.Sprint(list["files"].([]any)[0].(map[string]any)["purge_after"])); !kept.Equal(until) {
		t.Fatalf("%v", list)
	}
	// Scenario: the setting is removed.
	if code, out := e.do("DELETE", path, carol, ""); code != 200 || out["source"] != "configuration" || out["setting_days"] != nil {
		t.Fatalf("%d %v", code, out)
	}
	if recs := e.audit(audit.Filter{Action: "uploads.grace_reset"}); len(recs) != 1 || recs[0].Actor != "user:carol" {
		t.Fatalf("%+v", recs)
	}
	// Scenario: audit storage is down - nothing changes.
	_ = e.rt.Audit.Close()
	if code, _ := e.do("PUT", path, adminToken, `{"grace_days":9}`); code != http.StatusServiceUnavailable {
		t.Fatal(code)
	}
}
