package mcpserver_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sanyaden/ostrog/internal/brain"
	"github.com/sanyaden/ostrog/internal/config"
	"github.com/sanyaden/ostrog/internal/mcpserver"
	"github.com/sanyaden/ostrog/internal/testenv"
)

type withHeaders map[string]string

func (h withHeaders) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, v := range h {
		r.Header.Set(k, v)
	}
	return http.DefaultTransport.RoundTrip(r)
}

// Scenario: an agent reaches the MCP entry with tokens of the identity provider, its own
// and the user's, and gets exactly what the same pair gets everywhere else.
func TestProviderTokensOnTheMCPEntry(t *testing.T) {
	ctx := context.Background()
	p := testenv.NewOIDCProvider(t)
	cfg, err := config.Load(testenv.Examples(t, "../..", "  token_ttl: 1h\n", "  token_ttl: 1h\n"+p.YAML("")))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := cfg.Build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	svc := &brain.Service{Authz: rt.Authz, Audit: rt.Audit}
	srv := httptest.NewServer(mcpserver.HTTPHandler(svc, rt.Authenticate, cfg.ToolsFor))
	t.Cleanup(func() { srv.Close(); _ = rt.Close() })

	bob := p.Token(t, map[string]any{"sub": "u-bob", "preferred_username": "bob", "azp": "ostrog-web"})
	agent := p.Token(t, map[string]any{"sub": "s-1", "preferred_username": "service-account-research-agent", "azp": "research-agent"})
	ghost := p.Token(t, map[string]any{"sub": "s-2", "preferred_username": "service-account-ghost", "azp": "ghost"})

	connect := func(user, agent string) (*mcp.ClientSession, error) {
		tr := &mcp.StreamableClientTransport{Endpoint: srv.URL, MaxRetries: -1, DisableStandaloneSSE: true,
			HTTPClient: &http.Client{Transport: withHeaders{"Authorization": "Bearer " + user, mcpserver.AgentHeader: agent}}}
		cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, tr, nil)
		if err == nil {
			t.Cleanup(func() { _ = cs.Close() })
		}
		return cs, err
	}

	cs, err := connect(bob, agent)
	if err != nil {
		t.Fatal(err)
	}
	res, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	if got := strings.Join(names, ","); got != "get_asset,query,search_assets" && got != "search_assets,get_asset,query" {
		t.Fatalf("tools = %q", got)
	}
	readable := func(name string) any {
		out, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: mcpserver.ToolGet, Arguments: map[string]any{"name": name}})
		if err != nil || out.IsError {
			t.Fatalf("%s: %+v %v", name, out, err)
		}
		m, _ := out.StructuredContent.(map[string]any)
		return m["readable"]
	}
	// The same answers as with any other way of signing in: the agent reads customers
	// for bob, and holds no grant on orders whoever the user is.
	if readable("tpch.tiny.customer") != true || readable("tpch.tiny.orders") != false {
		t.Fatalf("customer=%v orders=%v", readable("tpch.tiny.customer"), readable("tpch.tiny.orders"))
	}

	for name, pair := range map[string][2]string{
		"a person's token in the agent's place": {bob, bob},
		"an agent's token in the user's place":  {agent, agent},
		"an unregistered client":                {bob, ghost},
		"ostrog's own token format":             {bob, strings.Repeat("a", 64)},
	} {
		if _, err := connect(pair[0], pair[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
