// Package mcpserver exposes the brain service to AI agents over the Model Context Protocol.
package mcpserver

import (
	"context"
	"errors"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sanyaden/ostrog/internal/brain"
	"github.com/sanyaden/ostrog/internal/model"
)

// Tool names. Write tools do not exist yet; when they do, they stay off unless enabled.
const (
	ToolSearch  = "search_assets"
	ToolGet     = "get_asset"
	ToolQuery   = "query"
	ToolLineage = "get_lineage"
)

// DefaultTools are enabled when an agent's configuration lists none.
var DefaultTools = []string{ToolSearch, ToolGet, ToolQuery, ToolLineage}

// Version is reported to clients.
var Version = "dev"

type searchIn struct {
	Query string `json:"query" jsonschema:"words to look for in names, comments and column names"`
	Limit int    `json:"limit,omitempty" jsonschema:"maximum results, 1 to 100"`
}
type searchOut struct {
	Assets []brain.Asset `json:"assets"`
}
type getIn struct {
	Name string `json:"name" jsonschema:"full name: catalog.schema.object"`
}
type queryIn struct {
	SQL     string `json:"sql" jsonschema:"read-only SQL, run through the governed gateway"`
	MaxRows int    `json:"max_rows,omitempty" jsonschema:"maximum rows to return, 1 to 1000"`
}
type lineageIn struct {
	Name string `json:"name" jsonschema:"full name: catalog.schema.object"`
}

// New builds an MCP server for one caller (an agent acting for a user) with the given tools.
func New(svc *brain.Service, caller model.Principal, tools []string) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "ostrog", Version: Version}, nil)
	if len(tools) == 0 {
		tools = DefaultTools
	}
	on := map[string]bool{}
	for _, t := range tools {
		on[t] = true
	}
	if on[ToolSearch] {
		mcp.AddTool(s, &mcp.Tool{Name: ToolSearch, Description: "Search catalog objects you are allowed to see."},
			func(ctx context.Context, _ *mcp.CallToolRequest, in searchIn) (*mcp.CallToolResult, searchOut, error) {
				as, err := svc.Search(ctx, caller, in.Query, in.Limit)
				return nil, searchOut{Assets: as}, err
			})
	}
	if on[ToolGet] {
		mcp.AddTool(s, &mcp.Tool{Name: ToolGet, Description: "Describe one catalog object, with masked columns marked."},
			func(ctx context.Context, _ *mcp.CallToolRequest, in getIn) (*mcp.CallToolResult, brain.Asset, error) {
				a, err := svc.Get(ctx, caller, in.Name)
				return nil, a, err
			})
	}
	if on[ToolQuery] {
		mcp.AddTool(s, &mcp.Tool{Name: ToolQuery, Description: "Run read-only SQL through the governed gateway. Filters and masks apply."},
			func(ctx context.Context, _ *mcp.CallToolRequest, in queryIn) (*mcp.CallToolResult, brain.Result, error) {
				r, err := svc.Query(ctx, caller, in.SQL, in.MaxRows)
				return nil, r, err
			})
	}
	if on[ToolLineage] {
		mcp.AddTool(s, &mcp.Tool{Name: ToolLineage, Description: "Upstream and downstream objects (not available yet)."},
			func(ctx context.Context, _ *mcp.CallToolRequest, in lineageIn) (*mcp.CallToolResult, map[string]any, error) {
				_, err := svc.Lineage(ctx, caller, in.Name)
				return nil, nil, err
			})
	}
	return s
}

// Authenticator resolves a bearer token to a principal (see identity.Directory.Authenticate).
type Authenticator func(token string) (model.Principal, error)

// AgentHeader carries the agent's own token. Authorization carries the user's token.
const AgentHeader = "X-Ostrog-Agent-Token"

// HTTPHandler serves MCP over streamable HTTP. Each session is bound to the agent
// (from AgentHeader) acting for the user (from the Authorization bearer token).
func HTTPHandler(svc *brain.Service, auth Authenticator, toolsFor func(agentID string) []string) http.Handler {
	h := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		caller, err := callerFrom(r, auth)
		if err != nil {
			return nil
		}
		return New(svc, caller, toolsFor(caller.ID))
	}, nil)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := callerFrom(r, auth); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func callerFrom(r *http.Request, auth Authenticator) (model.Principal, error) {
	userTok := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(userTok) <= len(prefix) || userTok[:len(prefix)] != prefix {
		return model.Principal{}, errors.New("missing user bearer token")
	}
	user, err := auth(userTok[len(prefix):])
	if err != nil {
		return model.Principal{}, err
	}
	agentTok := r.Header.Get(AgentHeader)
	if agentTok == "" {
		return model.Principal{}, errors.New("missing " + AgentHeader)
	}
	agent, err := auth(agentTok)
	if err != nil {
		return model.Principal{}, err
	}
	if agent.Kind != model.KindServicePrincipal {
		return model.Principal{}, errors.New("agent token must belong to a service principal")
	}
	if user.Kind != model.KindUser {
		return model.Principal{}, errors.New("user token must belong to a user")
	}
	agent.OnBehalfOf = &user
	return agent, nil
}
