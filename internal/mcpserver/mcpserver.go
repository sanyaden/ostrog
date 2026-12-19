// Package mcpserver exposes the brain service to AI agents over the Model Context Protocol.
package mcpserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"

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

// ReadTools are all the read-only tools. An agent gets only the tools its
// configuration lists; an agent that is not configured gets none.
var ReadTools = []string{ToolSearch, ToolGet, ToolQuery, ToolLineage}

// KnownTool reports whether name is a tool this server implements.
func KnownTool(name string) bool {
	for _, t := range ReadTools {
		if t == name {
			return true
		}
	}
	return false
}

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

// CallerFunc resolves who is calling, at the time of the call. Resolving on every
// call means a suspended agent, a disabled user or a changed group takes effect at
// once, even in the middle of a session.
type CallerFunc func(ctx context.Context) (brain.Caller, error)

// New builds an MCP server whose calls are made by whoever caller resolves to, with
// only the given tools enabled. A call to any other tool is refused and recorded.
func New(svc *brain.Service, caller CallerFunc, tools []string) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "ostrog", Version: Version}, nil)
	on := map[string]bool{}
	for _, t := range tools {
		if KnownTool(t) {
			on[t] = true
		}
	}
	if on[ToolSearch] {
		mcp.AddTool(s, &mcp.Tool{Name: ToolSearch, Description: "Search catalog objects you are allowed to see."},
			func(ctx context.Context, _ *mcp.CallToolRequest, in searchIn) (*mcp.CallToolResult, searchOut, error) {
				c, err := caller(ctx)
				if err != nil {
					return nil, searchOut{}, err
				}
				as, err := svc.Search(ctx, c, in.Query, in.Limit)
				return nil, searchOut{Assets: as}, err
			})
	}
	if on[ToolGet] {
		mcp.AddTool(s, &mcp.Tool{Name: ToolGet, Description: "Describe one catalog object, with masked columns marked."},
			func(ctx context.Context, _ *mcp.CallToolRequest, in getIn) (*mcp.CallToolResult, brain.Asset, error) {
				c, err := caller(ctx)
				if err != nil {
					return nil, brain.Asset{}, err
				}
				a, err := svc.Get(ctx, c, in.Name)
				return nil, a, err
			})
	}
	if on[ToolQuery] {
		mcp.AddTool(s, &mcp.Tool{Name: ToolQuery, Description: "Run read-only SQL through the governed gateway. Filters and masks apply."},
			func(ctx context.Context, _ *mcp.CallToolRequest, in queryIn) (*mcp.CallToolResult, brain.Result, error) {
				c, err := caller(ctx)
				if err != nil {
					return nil, brain.Result{}, err
				}
				r, err := svc.Query(ctx, c, in.SQL, in.MaxRows)
				return nil, r, err
			})
	}
	if on[ToolLineage] {
		mcp.AddTool(s, &mcp.Tool{Name: ToolLineage, Description: "Upstream and downstream objects (not available yet)."},
			func(ctx context.Context, _ *mcp.CallToolRequest, in lineageIn) (*mcp.CallToolResult, map[string]any, error) {
				c, err := caller(ctx)
				if err != nil {
					return nil, nil, err
				}
				out, err := svc.Lineage(ctx, c, in.Name)
				return nil, out, err
			})
	}
	// A call to a tool that is not enabled for this agent never reaches a handler.
	// Catch it here, so that the refusal is recorded.
	s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "tools/call" {
				if p, ok := req.GetParams().(*mcp.CallToolParamsRaw); ok && !on[p.Name] {
					c, err := caller(ctx)
					if err != nil {
						return nil, err
					}
					if err := svc.RecordRefusedTool(ctx, c, p.Name); err != nil {
						return nil, err
					}
					return nil, errors.New("tool is not enabled for this agent")
				}
			}
			return next(ctx, method, req)
		}
	})
	return s
}

// Authenticator resolves a bearer token to a principal (see identity.Directory.Authenticate).
type Authenticator func(token string) (model.Principal, error)

// Headers of the HTTP transport. Authorization carries the user's token.
const (
	AgentHeader   = "X-Ostrog-Agent-Token" // the agent's own token
	SessionHeader = "X-Ostrog-Session"     // optional: an id that ties the calls of one agent session together
)

// maxBody bounds one MCP request.
const maxBody = 1 << 20

// NewSessionID returns a random session id.
func NewSessionID() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic(err) // the system's random source is broken; nothing sensible can continue
	}
	return hex.EncodeToString(b)
}

// HTTPHandler serves MCP over streamable HTTP, without server-side sessions: every request
// is authenticated on its own, as the agent (AgentHeader) acting for the user (Authorization
// bearer token), and gets the tools enabled for that agent at that moment. Nothing about a
// caller outlives its request, so there is no session to steal or to go stale.
func HTTPHandler(svc *brain.Service, auth Authenticator, toolsFor func(agentID string) []string) http.Handler {
	type ctxKey struct{}
	h := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		c, ok := r.Context().Value(ctxKey{}).(brain.Caller)
		if !ok {
			return nil
		}
		return New(svc, func(context.Context) (brain.Caller, error) { return c, nil }, toolsFor(c.Principal.ID))
	}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := callerFrom(r, auth)
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="ostrog"`)
			http.Error(w, "authentication failed: "+err.Error(), http.StatusUnauthorized)
			return
		}
		session := r.Header.Get(SessionHeader)
		if !model.ValidID(session) {
			session = NewSessionID()
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, brain.Caller{Principal: p, Session: session})))
	})
}

func callerFrom(r *http.Request, auth Authenticator) (model.Principal, error) {
	const prefix = "Bearer "
	userTok := r.Header.Get("Authorization")
	if !strings.HasPrefix(userTok, prefix) || len(userTok) == len(prefix) {
		return model.Principal{}, errors.New("missing user bearer token")
	}
	agentTok := r.Header.Get(AgentHeader)
	if agentTok == "" {
		return model.Principal{}, errors.New("missing " + AgentHeader)
	}
	// The same message for every failure, so a caller cannot probe which token is valid.
	bad := errors.New("invalid user or agent token")
	user, err := auth(strings.TrimPrefix(userTok, prefix))
	if err != nil || user.Kind != model.KindUser {
		return model.Principal{}, bad
	}
	agent, err := auth(agentTok)
	if err != nil || agent.Kind != model.KindServicePrincipal {
		return model.Principal{}, bad
	}
	agent.OnBehalfOf = &user
	return agent, nil
}
