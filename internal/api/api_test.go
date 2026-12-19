package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/sanyaden/ostrog/internal/config"
)

// runtime builds the example configuration with a temporary audit database.
func runtime(t *testing.T) (*config.Runtime, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	for _, f := range []string{"ostrog.yaml", "tags.yaml", "directory.yaml", "grants.yaml", "objects.yaml", "policies.yaml", "connectors.yaml"} {
		b, err := os.ReadFile(filepath.Join("../../examples", f))
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, f), b, 0o600)
	}
	cfg, err := config.Load(filepath.Join(dir, "ostrog.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := cfg.Build(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rt.Audit.Close() })
	srv := httptest.NewServer((&Server{RT: rt, AdminToken: "admin-secret"}).Handler())
	t.Cleanup(srv.Close)
	return rt, srv
}

func do(t *testing.T, method, url, token string, body any) (int, map[string]any) {
	t.Helper()
	var rd *bytes.Reader
	if b, ok := body.([]byte); ok {
		rd = bytes.NewReader(b)
	} else {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, url, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestExampleConfigurationBuilds(t *testing.T) {
	_, srv := runtime(t)
	code, out := do(t, "GET", srv.URL+"/healthz", "", nil)
	if code != 200 || out["status"] != "ok" {
		t.Fatalf("health: %d %v", code, out)
	}
}

func TestDecisionEndpoint(t *testing.T) {
	_, srv := runtime(t)
	if code, _ := do(t, "POST", srv.URL+"/v1/decisions", "", map[string]any{}); code != http.StatusUnauthorized {
		t.Fatal("decisions need the admin token")
	}
	_, out := do(t, "POST", srv.URL+"/v1/decisions", "admin-secret", map[string]any{"principal": "bob", "object": "main.sales.orders"})
	if out["allow"] != true {
		t.Fatalf("bob should read orders: %v", out)
	}
	_, out = do(t, "POST", srv.URL+"/v1/decisions", "admin-secret", map[string]any{"principal": "bob", "object": "main.hr.candidates"})
	if out["allow"] == true {
		t.Fatalf("bob must not read candidates: %v", out)
	}
	_, out = do(t, "POST", srv.URL+"/v1/decisions", "admin-secret", map[string]any{"principal": "research-agent", "on_behalf_of": "bob", "object": "main.sales.orders"})
	if out["allow"] != true {
		t.Fatalf("agent for bob should read orders: %v", out)
	}
}

func TestCandidatesAreGatewayOnly(t *testing.T) {
	_, srv := runtime(t)
	_, out := do(t, "GET", srv.URL+"/v1/credentials/check?object=main.hr.candidates", "admin-secret", nil)
	if out["allowed"] != false {
		t.Fatalf("personal data must be gateway only: %v", out)
	}
	_, out = do(t, "GET", srv.URL+"/v1/credentials/check?object=main.web.pages", "admin-secret", nil)
	if out["allowed"] != true {
		t.Fatalf("public pages may be read directly: %v", out)
	}
}

func TestAuditIsSecurityOnlyAndAppendOnly(t *testing.T) {
	rt, srv := runtime(t)
	bobTok, _ := rt.Directory.IssueToken("bob")
	aliceTok, _ := rt.Directory.IssueToken("alice")
	if code, _ := do(t, "GET", srv.URL+"/v1/audit", bobTok, nil); code != http.StatusForbidden {
		t.Fatal("bob is not in security")
	}
	if code, _ := do(t, "GET", srv.URL+"/v1/audit", aliceTok, nil); code != http.StatusOK {
		t.Fatal("alice is in security")
	}
	if code, _ := do(t, "DELETE", srv.URL+"/v1/audit/1", aliceTok, nil); code != http.StatusMethodNotAllowed {
		t.Fatal("audit records cannot be deleted")
	}
	_, out := do(t, "GET", srv.URL+"/v1/audit?action=audit.modify_attempt", aliceTok, nil)
	recs := out["records"].([]any)
	if len(recs) != 1 || recs[0].(map[string]any)["actor"] != "alice" {
		t.Fatalf("attempt must be recorded: %v", out)
	}
	_, out = do(t, "GET", srv.URL+"/v1/audit/verify", aliceTok, nil)
	if out["intact"] != true {
		t.Fatalf("chain should be intact: %v", out)
	}
}

func TestInvalidPolicyIsNotApplied(t *testing.T) {
	rt, srv := runtime(t)
	before := rt.Policies.Current().Version()
	_, out := do(t, "POST", srv.URL+"/v1/policies/validate", "admin-secret", []byte("version: 1\npolicies:\n  - {id: x, effect: allow}\n"))
	if out["valid"] != false {
		t.Fatalf("invalid policy accepted: %v", out)
	}
	os.WriteFile(rt.Config.Path("policies.yaml"), []byte("version: 2\n"), 0o600)
	code, _ := do(t, "POST", srv.URL+"/v1/policies/reload", "admin-secret", nil)
	if code != http.StatusUnprocessableEntity || rt.Policies.Current().Version() != before {
		t.Fatal("a broken policy file must leave the active set in force")
	}
}

func TestClassReviewApprovedBySecurity(t *testing.T) {
	rt, srv := runtime(t)
	bob, _ := rt.Directory.Principal("bob")
	rv, err := rt.Objects.SetClass(bob, "main.sales.orders", "public")
	if err != nil || rv == nil {
		t.Fatalf("expected review: %v", err)
	}
	aliceTok, _ := rt.Directory.IssueToken("alice")
	code, out := do(t, "POST", srv.URL+"/v1/reviews/1/approve", aliceTok, nil)
	if code != 200 {
		t.Fatalf("approve failed: %d %v", code, out)
	}
	if o, _ := rt.Objects.Get("main.sales.orders"); o.DataClass != "public" {
		t.Fatal("approved class not applied")
	}
}
