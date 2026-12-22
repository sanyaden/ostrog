package mcpserver

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/model"
)

// delegationFixture serves MCP with both paths: two tokens, and one token of a trusted
// bus. The bus's tokens are stood in for by a map: "bus-w1" is agent-1 acting for the
// user w1 in run "run-9", and so on.
func delegationFixture(t *testing.T) (*httptest.Server, *audit.Log) {
	t.Helper()
	svc, log := service(t)
	agent := func(id string, user model.Principal) model.Principal {
		u := user
		return model.Principal{ID: id, Kind: model.KindServicePrincipal, Groups: []string{"agents"}, OnBehalfOf: &u}
	}
	type res struct {
		p   model.Principal
		run string
	}
	busTokens := map[string]res{
		"bus-w1":        {agent("agent-1", webUser), "run-9"},
		"bus-hr1":       {agent("agent-1", hrUser), ""},
		"bus-badrun":    {agent("agent-1", webUser), "bad run"},
		"bus-agent2":    {agent("agent-2", webUser), "run-2"},
		"bus-noperson":  {model.Principal{ID: "agent-1", Kind: model.KindServicePrincipal}, ""},
		"bus-userasagt": {model.Principal{ID: "w1", Kind: model.KindUser, OnBehalfOf: &webUser}, ""},
	}
	delegate := func(tok string) (model.Principal, string, error) {
		r, ok := busTokens[tok]
		if !ok {
			return model.Principal{}, "", errors.New("bad token")
		}
		return r.p, r.run, nil
	}
	tokens := map[string]model.Principal{
		"user-w1": webUser,
		"agent-1": {ID: "agent-1", Kind: model.KindServicePrincipal, Groups: []string{"agents"}},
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
	srv := httptest.NewServer(HTTPHandlerWithDelegation(svc, auth, delegate, toolsFor))
	t.Cleanup(srv.Close)
	return srv, log
}

func runOf(t *testing.T, r audit.Record) string {
	t.Helper()
	var d map[string]any
	_ = json.Unmarshal(r.Details, &d)
	s, _ := d["run_id"].(string)
	return s
}

// Scenario: one token of a trusted bus stands for the agent and the person; the call is
// scoped to both and its audit records carry the bus's run.
func TestHTTPDelegatedTokenIsScopedAndRecordsTheRun(t *testing.T) {
	srv, log := delegationFixture(t)
	cs, err := httpSession(t, srv.URL, http.Header{"Authorization": {"Bearer bus-w1"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := toolNames(t, cs); got != "get_asset,search_assets" {
		t.Fatalf("tools of the agent the token names: %q", got)
	}
	out, isErr := callTool(t, cs, ToolSearch, map[string]any{"query": ""})
	if isErr || len(out["assets"].([]any)) != 1 {
		t.Fatalf("search: %v", out)
	}
	// Without a session header the run ties the calls together.
	recs, _ := log.Query(ctx, audit.Filter{RequestID: "run-9"})
	if len(recs) != 1 || recs[0].Actor != "sp:agent-1" || recs[0].OnBehalfOf != "user:w1" || runOf(t, recs[0]) != "run-9" {
		t.Fatalf("records of the run: %+v", recs)
	}

	// With a session header the session is the request id and the run is still recorded.
	cs2, err := httpSession(t, srv.URL, http.Header{"Authorization": {"Bearer bus-w1"}, SessionHeader: {"sess-1"}})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = callTool(t, cs2, ToolSearch, map[string]any{"query": ""})
	recs, _ = log.Query(ctx, audit.Filter{RequestID: "sess-1"})
	if len(recs) != 1 || runOf(t, recs[0]) != "run-9" {
		t.Fatalf("session and run: %+v", recs)
	}

	// The same agent acting for another person sees what that person may see.
	cs3, err := httpSession(t, srv.URL, http.Header{"Authorization": {"Bearer bus-hr1"}})
	if err != nil {
		t.Fatal(err)
	}
	out3, _ := callTool(t, cs3, ToolSearch, map[string]any{"query": ""})
	recs, _ = log.Query(ctx, audit.Filter{OnBehalfOf: "user:hr1"})
	if len(recs) != 1 || runOf(t, recs[0]) != "" || len(recs[0].RequestID) != 24 {
		t.Fatalf("no run: a random session id and no run_id: %+v", recs)
	}
	if !strings.Contains(asJSON(out3), "main.hr.candidates") || len(out3["assets"].([]any)) != 2 {
		t.Fatalf("acting for an HR user the agent sees what that user may see: %v", out3)
	}

	// A run id that is not a valid id is not recorded.
	cs4, err := httpSession(t, srv.URL, http.Header{"Authorization": {"Bearer bus-badrun"}})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = callTool(t, cs4, ToolSearch, map[string]any{"query": ""})
	recs, _ = log.Query(ctx, audit.Filter{Action: "mcp.search_assets"})
	for _, r := range recs {
		// The whole invalid id is looked for: a random request id is hex and may hold "bad".
		if strings.Contains(runOf(t, r), "bad run") || strings.Contains(r.RequestID, "bad run") {
			t.Fatalf("an invalid run id must be dropped: %+v", r)
		}
	}
}

func asJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// Scenario: the two-token path still works beside the bus, and takes precedence when
// the agent header is present; it records a run named in the run header.
func TestHTTPTwoTokensStillWorkWithDelegation(t *testing.T) {
	srv, log := delegationFixture(t)
	cs, err := httpSession(t, srv.URL, http.Header{"Authorization": {"Bearer user-w1"}, AgentHeader: {"agent-1"}, RunHeader: {"run-h"}})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = callTool(t, cs, ToolSearch, map[string]any{"query": ""})
	recs, _ := log.Query(ctx, audit.Filter{RequestID: "run-h"})
	if len(recs) != 1 || recs[0].OnBehalfOf != "user:w1" || runOf(t, recs[0]) != "run-h" {
		t.Fatalf("two tokens with a run header: %+v", recs)
	}
	// A bus token with an agent header is taken as a user token, and refused as one.
	if _, err := httpSession(t, srv.URL, http.Header{"Authorization": {"Bearer bus-w1"}, AgentHeader: {"agent-1"}}); err == nil {
		t.Fatal("with an agent header the bearer must be a user token")
	}
}

func TestHTTPRejectsBadDelegatedTokens(t *testing.T) {
	srv, _ := delegationFixture(t)
	for name, tok := range map[string]string{
		"unknown":             "nope",
		"no person":           "bus-noperson",
		"user named as agent": "bus-userasagt",
		"user token alone":    "user-w1",
	} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Authorization", "Bearer "+tok)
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
}

// Without a trusted bus, a lone bearer token is refused as before.
func TestHTTPWithoutDelegationNeedsTwoTokens(t *testing.T) {
	srv, _, _ := httpFixture(t)
	if _, err := httpSession(t, srv.URL, http.Header{"Authorization": {"Bearer user-w1"}}); err == nil {
		t.Fatal("a lone bearer token must be refused when no bus is trusted")
	}
}
