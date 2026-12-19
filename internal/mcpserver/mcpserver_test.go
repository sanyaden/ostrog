package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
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

var ctx = context.Background()

func service(t *testing.T) (*brain.Service, *audit.Log) {
	t.Helper()
	reg, err := tags.NewRegistry(tags.Config{Tags: []tags.TagDef{{Key: "pii", Values: []string{"email"}}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []model.Resource{
		{Name: "main.hr.candidates", DataClass: "personal", Comment: "candidates",
			Columns: []model.Column{{Name: "name", Type: "string"}, {Name: "email", Type: "string", Tags: map[string]string{"pii": "email"}}}},
		{Name: "main.web.pages", DataClass: "public", Comment: "public pages", Columns: []model.Column{{Name: "title", Type: "string"}}},
		{Name: "main.finance.ledger", DataClass: "confidential", Comment: "ledger", Columns: []model.Column{{Name: "amount"}}},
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
			{Securable: "main.hr", Grantee: "group:agents", Privileges: []grants.Privilege{grants.Browse}},
			{Securable: "main.web", Grantee: "group:agents", Privileges: []grants.Privilege{grants.Select}},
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
	return &brain.Service{Authz: &authz.Authorizer{Grants: g, Objects: reg, Policies: ps}, Audit: log}, log
}

func connect(t *testing.T, srv *mcp.Server) *mcp.ClientSession {
	t.Helper()
	ct, st := mcp.NewInMemoryTransports()
	if _, err := srv.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

var (
	hrUser  = model.Principal{ID: "hr1", Kind: model.KindUser, Groups: []string{"hr", "staff"}}
	webUser = model.Principal{ID: "w1", Kind: model.KindUser, Groups: []string{"staff"}}
)

func fixed(u model.Principal) CallerFunc {
	return func(context.Context) (brain.Caller, error) {
		return brain.Caller{Principal: model.Principal{ID: "agent-1", Kind: model.KindServicePrincipal, Groups: []string{"agents"}, OnBehalfOf: &u}, Session: "s1"}, nil
	}
}

func toolNames(t *testing.T, cs *mcp.ClientSession) string {
	t.Helper()
	res, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	return strings.Join(names, ",")
}

func callTool(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (map[string]any, bool) {
	t.Helper()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return map[string]any{"error": err.Error()}, true
	}
	out := map[string]any{}
	if res.StructuredContent != nil {
		b, _ := json.Marshal(res.StructuredContent)
		_ = json.Unmarshal(b, &out)
	}
	if res.IsError && len(res.Content) > 0 {
		if tc, ok := res.Content[0].(*mcp.TextContent); ok {
			out["error"] = tc.Text
		}
	}
	return out, res.IsError
}

// Scenario: Tool list.
func TestToolListShowsOnlyEnabledTools(t *testing.T) {
	svc, _ := service(t)
	if got := toolNames(t, connect(t, New(svc, fixed(webUser), []string{ToolSearch, ToolGet}))); got != "get_asset,search_assets" {
		t.Fatalf("tools = %q", got)
	}
	if got := toolNames(t, connect(t, New(svc, fixed(webUser), ReadTools))); got != "get_asset,get_lineage,query,search_assets" {
		t.Fatalf("all read tools = %q", got)
	}
	// Nothing configured means nothing enabled, and unknown names enable nothing.
	if got := toolNames(t, connect(t, New(svc, fixed(webUser), nil))); got != "" {
		t.Fatalf("an agent without configuration must get no tools, got %q", got)
	}
	if got := toolNames(t, connect(t, New(svc, fixed(webUser), []string{"drop_table", "write_file"}))); got != "" {
		t.Fatalf("write tools do not exist and must not appear, got %q", got)
	}
}

// Scenario: Search.
func TestSearchReturnsOnlyWhatUserMaySee(t *testing.T) {
	svc, log := service(t)
	out, isErr := callTool(t, connect(t, New(svc, fixed(webUser), ReadTools)), ToolSearch, map[string]any{"query": ""})
	if isErr {
		t.Fatalf("search failed: %v", out)
	}
	assets := out["assets"].([]any)
	if len(assets) != 1 || assets[0].(map[string]any)["name"] != "main.web.pages" {
		t.Fatalf("a staff user sees only web pages through the agent: %v", assets)
	}
	out, _ = callTool(t, connect(t, New(svc, fixed(hrUser), ReadTools)), ToolSearch, map[string]any{"query": "candidates"})
	cand := out["assets"].([]any)[0].(map[string]any)
	for _, c := range cand["columns"].([]any) {
		if _, described := c.(map[string]any)["type"]; described {
			t.Fatalf("columns the pair cannot read are not described beyond their names: %v", c)
		}
	}
	recs, _ := log.Query(ctx, audit.Filter{Action: "mcp.search_assets"})
	if len(recs) != 2 || recs[0].Actor != "sp:agent-1" || recs[0].OnBehalfOf != "user:w1" || recs[0].RequestID != "s1" {
		t.Fatalf("audit: %+v", recs)
	}
}

func TestGetHidesInvisibleObjectsAndAudits(t *testing.T) {
	svc, log := service(t)
	cs := connect(t, New(svc, fixed(webUser), ReadTools))
	out, isErr := callTool(t, cs, ToolGet, map[string]any{"name": "main.finance.ledger"})
	if !isErr || !strings.Contains(out["error"].(string), "not found") {
		t.Fatalf("invisible object must look missing: %v", out)
	}
	out, isErr = callTool(t, cs, ToolGet, map[string]any{"name": "main.web.pages"})
	if isErr || out["name"] != "main.web.pages" || out["readable"] != true {
		t.Fatalf("get: %v", out)
	}
	recs, _ := log.Query(ctx, audit.Filter{Action: "mcp.get_asset"})
	if len(recs) != 2 || recs[0].Decision != "deny" || recs[1].Decision != "allow" {
		t.Fatalf("audit: %+v", recs)
	}
}

func TestQueryWithoutGatewayIsRefusedAndTraced(t *testing.T) {
	svc, log := service(t)
	cs := connect(t, New(svc, fixed(webUser), ReadTools))
	out, isErr := callTool(t, cs, ToolQuery, map[string]any{"sql": "select 1"})
	if !isErr || !strings.Contains(out["error"].(string), "not configured") {
		t.Fatalf("query without a gateway: %v", out)
	}
	if out, isErr := callTool(t, cs, ToolLineage, map[string]any{"name": "main.web.pages"}); !isErr || !strings.Contains(out["error"].(string), "not available") {
		t.Fatalf("lineage: %v", out)
	}
	recs, _ := log.Query(ctx, audit.Filter{Action: "mcp.query"})
	if len(recs) != 1 || recs[0].Decision != "deny" {
		t.Fatalf("audit: %+v", recs)
	}
}

// Scenario: Write not allowed.
func TestCallToDisabledToolIsDeniedAndRecorded(t *testing.T) {
	svc, log := service(t)
	cs := connect(t, New(svc, fixed(webUser), []string{ToolSearch}))
	for _, tool := range []string{ToolQuery, "delete_table"} {
		out, isErr := callTool(t, cs, tool, map[string]any{"sql": "drop table x"})
		if !isErr || !strings.Contains(out["error"].(string), "not enabled") {
			t.Fatalf("%s must be denied: %v", tool, out)
		}
	}
	recs, _ := log.Query(ctx, audit.Filter{Action: "mcp.refused_tool"})
	if len(recs) != 2 || recs[0].Object != "query" || recs[1].Object != "delete_table" || recs[0].Decision != "deny" || recs[0].OnBehalfOf != "user:w1" {
		t.Fatalf("refused calls must be recorded: %+v", recs)
	}
}

// The caller is resolved on every call, so a change takes effect inside a running session.
func TestCallerIsResolvedOnEveryCall(t *testing.T) {
	svc, _ := service(t)
	current := hrUser
	var failing error
	cs := connect(t, New(svc, func(context.Context) (brain.Caller, error) {
		if failing != nil {
			return brain.Caller{}, failing
		}
		u := current
		return brain.Caller{Principal: model.Principal{ID: "agent-1", Kind: model.KindServicePrincipal, Groups: []string{"agents"}, OnBehalfOf: &u}}, nil
	}, ReadTools))
	out, _ := callTool(t, cs, ToolSearch, map[string]any{"query": "candidates"})
	if len(out["assets"].([]any)) != 1 {
		t.Fatal("hr user sees candidates")
	}
	current = webUser // the user left the hr group
	out, _ = callTool(t, cs, ToolSearch, map[string]any{"query": "candidates"})
	if len(out["assets"].([]any)) != 0 {
		t.Fatal("after the group change the same session must see nothing")
	}
	failing = errors.New("service principal is suspended")
	for tool, args := range map[string]map[string]any{
		ToolSearch: {"query": "x"}, ToolGet: {"name": "main.web.pages"}, ToolQuery: {"sql": "select 1"},
		ToolLineage: {"name": "main.web.pages"}, "unknown_tool": {},
	} {
		if out, isErr := callTool(t, cs, tool, args); !isErr || !strings.Contains(out["error"].(string), "suspended") {
			t.Fatalf("%s: a suspended agent must be refused inside its session: %v", tool, out)
		}
	}
}

// ---- HTTP transport ----

type headerTransport struct{ h http.Header }

func (ht headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, v := range ht.h {
		r.Header[k] = v
	}
	return http.DefaultTransport.RoundTrip(r)
}

func httpFixture(t *testing.T) (*httptest.Server, *audit.Log, map[string]model.Principal) {
	t.Helper()
	svc, log := service(t)
	tokens := map[string]model.Principal{
		"user-w1":  webUser,
		"user-hr1": hrUser,
		"agent-1":  {ID: "agent-1", Kind: model.KindServicePrincipal, Groups: []string{"agents"}},
		"agent-2":  {ID: "agent-2", Kind: model.KindServicePrincipal, Groups: []string{"agents"}},
	}
	auth := func(tok string) (model.Principal, error) {
		p, ok := tokens[tok]
		if !ok {
			return model.Principal{}, errors.New("bad token")
		}
		return p, nil
	}
	toolsFor := func(agent string) []string {
		if agent == "agent-1" {
			return []string{ToolSearch, ToolGet}
		}
		return nil
	}
	srv := httptest.NewServer(HTTPHandler(svc, auth, toolsFor))
	t.Cleanup(srv.Close)
	return srv, log, tokens
}

func httpSession(t *testing.T, url string, hdr http.Header) (*mcp.ClientSession, error) {
	t.Helper()
	tr := &mcp.StreamableClientTransport{Endpoint: url, HTTPClient: &http.Client{Transport: headerTransport{hdr}}, MaxRetries: -1, DisableStandaloneSSE: true}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, tr, nil)
	if err == nil {
		t.Cleanup(func() { _ = cs.Close() })
	}
	return cs, err
}

func hdr(user, agent, session string) http.Header {
	h := http.Header{}
	if user != "" {
		h.Set("Authorization", "Bearer "+user)
	}
	if agent != "" {
		h.Set(AgentHeader, agent)
	}
	if session != "" {
		h.Set(SessionHeader, session)
	}
	return h
}

func TestHTTPEveryRequestIsAuthenticatedAndScoped(t *testing.T) {
	srv, log, tokens := httpFixture(t)
	cs, err := httpSession(t, srv.URL, hdr("user-w1", "agent-1", "sess-7"))
	if err != nil {
		t.Fatal(err)
	}
	if got := toolNames(t, cs); got != "get_asset,search_assets" {
		t.Fatalf("tools for agent-1 = %q", got)
	}
	out, isErr := callTool(t, cs, ToolSearch, map[string]any{"query": ""})
	if isErr || len(out["assets"].([]any)) != 1 {
		t.Fatalf("search over http: %v", out)
	}
	if out, isErr := callTool(t, cs, ToolQuery, map[string]any{"sql": "select 1"}); !isErr {
		t.Fatalf("a tool that is not enabled for the agent must be refused: %v", out)
	}
	recs, _ := log.Query(ctx, audit.Filter{RequestID: "sess-7"})
	if len(recs) != 2 || recs[0].Action != "mcp.search_assets" || recs[1].Action != "mcp.refused_tool" || recs[0].OnBehalfOf != "user:w1" {
		t.Fatalf("the calls of one session are listed in order: %+v", recs)
	}

	// An agent without configuration gets no tools.
	cs2, err := httpSession(t, srv.URL, hdr("user-w1", "agent-2", ""))
	if err != nil {
		t.Fatal(err)
	}
	if got := toolNames(t, cs2); got != "" {
		t.Fatalf("agent-2 must have no tools, got %q", got)
	}
	if out, isErr := callTool(t, cs2, ToolSearch, map[string]any{}); !isErr {
		t.Fatalf("agent-2 must not search: %v", out)
	}
	recs, _ = log.Query(ctx, audit.Filter{Actor: "sp:agent-2"})
	if len(recs) != 1 || len(recs[0].RequestID) != 24 {
		t.Fatalf("without a session header a random id is recorded: %+v", recs)
	}

	// Revoking a token cuts a connected client off at its next request.
	delete(tokens, "user-w1")
	if out, isErr := callTool(t, cs, ToolSearch, map[string]any{"query": ""}); !isErr {
		t.Fatalf("a revoked token must stop working at once: %v", out)
	}
}

func TestHTTPRejectsBadCredentials(t *testing.T) {
	srv, _, _ := httpFixture(t)
	cases := map[string]http.Header{
		"no tokens":            hdr("", "", ""),
		"no agent token":       hdr("user-w1", "", ""),
		"no user token":        hdr("", "agent-1", ""),
		"unknown user token":   hdr("nope", "agent-1", ""),
		"unknown agent token":  hdr("user-w1", "nope", ""),
		"agent as user":        hdr("agent-1", "agent-1", ""),
		"user as agent":        hdr("user-w1", "user-hr1", ""),
		"two users":            hdr("user-w1", "user-w1", ""),
		"empty bearer":         {"Authorization": {"Bearer "}, AgentHeader: {"agent-1"}},
		"not a bearer":         {"Authorization": {"Basic dXNlcg=="}, AgentHeader: {"agent-1"}},
		"token in wrong order": hdr("agent-1", "user-w1", ""),
	}
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	for name, h := range cases {
		req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(body))
		req.Header = h.Clone()
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") == "" {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
	}
	if _, err := httpSession(t, srv.URL, hdr("nope", "agent-1", "")); err == nil {
		t.Error("a client with a bad token must not connect")
	}
}

func TestHTTPBodyLimitAndInvalidSession(t *testing.T) {
	srv, log, _ := httpFixture(t)
	req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"x":"`+strings.Repeat("a", maxBody)+`"}}`))
	req.Header = hdr("user-w1", "agent-1", "")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatal("an oversized request must be rejected")
	}
	cs, err := httpSession(t, srv.URL, hdr("user-w1", "agent-1", "bad session id\twith tab"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = callTool(t, cs, ToolSearch, map[string]any{"query": ""})
	recs, _ := log.Query(ctx, audit.Filter{Action: "mcp.search_assets"})
	if len(recs) != 1 || strings.Contains(recs[0].RequestID, "bad") {
		t.Fatalf("an invalid session id must be replaced: %+v", recs)
	}
	if !KnownTool(ToolQuery) || KnownTool("nope") {
		t.Fatal("KnownTool")
	}
}
