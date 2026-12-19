// Command ostrog runs the governance layer for Unity Catalog OSS.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sanyaden/ostrog/internal/api"
	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/brain"
	"github.com/sanyaden/ostrog/internal/config"
	"github.com/sanyaden/ostrog/internal/gateway"
	"github.com/sanyaden/ostrog/internal/mcpserver"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/policy"
)

var version = "dev"

const usage = `ostrog: open governance layer for Unity Catalog OSS

Usage:
  ostrog serve -config ostrog.yaml
  ostrog mcp-stdio -config ostrog.yaml -agent AGENT_ID -user USER_ID
  ostrog validate-policies [-classes c1,c2,...] FILE
  ostrog audit-verify -db FILE
  ostrog version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "mcp-stdio":
		err = mcpStdio(os.Args[2:])
	case "validate-policies":
		err = validatePolicies(os.Args[2:])
	case "audit-verify":
		err = auditVerify(os.Args[2:])
	case "version":
		fmt.Println(version)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ostrog:", err)
		os.Exit(1)
	}
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", "ostrog.yaml", "configuration file")
	fs.Parse(args)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	rt, err := cfg.Build(ctx)
	if err != nil {
		return err
	}
	defer rt.Audit.Close()
	mcpserver.Version = version

	adminToken := os.Getenv(cfg.AdminTokenEnv)
	if cfg.AdminTokenEnv != "" && adminToken == "" {
		slog.Warn("admin token variable is empty; admin endpoints are disabled", "env", cfg.AdminTokenEnv)
	}
	servers := []*http.Server{{Addr: cfg.Listen, Handler: (&api.Server{RT: rt, AdminToken: adminToken}).Handler(), ReadHeaderTimeout: 10 * time.Second}}

	if cfg.GuardListen != "" {
		if cfg.UnityCatalog.URL == "" {
			return errors.New("guard_listen needs unity_catalog.url")
		}
		up, err := url.Parse(cfg.UnityCatalog.URL)
		if err != nil {
			return err
		}
		g := gateway.NewGuard(up, rt.Authz, rt.Audit)
		g.AllowPathCredentials = cfg.AllowPathCredentials
		servers = append(servers, &http.Server{Addr: cfg.GuardListen, Handler: g, ReadHeaderTimeout: 10 * time.Second})
	}
	if cfg.MCPListen != "" {
		svc := &brain.Service{Authz: rt.Authz, Audit: rt.Audit}
		if cfg.Trino.URL != "" {
			svc.Querier = brain.TrinoQuerier{URL: cfg.Trino.URL}
		}
		h := mcpserver.HTTPHandler(svc, rt.Directory.Authenticate, cfg.ToolsFor)
		servers = append(servers, &http.Server{Addr: cfg.MCPListen, Handler: h, ReadHeaderTimeout: 10 * time.Second})
	}

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if _, err := rt.ReloadPolicies(); err != nil {
				slog.Error("policy reload rejected; previous set stays active", "err", err)
			} else {
				slog.Info("policies reloaded", "version", rt.Policies.Current().Version())
			}
		}
	}()

	errc := make(chan error, len(servers))
	for _, s := range servers {
		slog.Info("listening", "addr", s.Addr)
		go func(s *http.Server) { errc <- s.ListenAndServe() }(s)
	}
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shutdown)
	}
	return nil
}

func mcpStdio(args []string) error {
	fs := flag.NewFlagSet("mcp-stdio", flag.ExitOnError)
	cfgPath := fs.String("config", "ostrog.yaml", "configuration file")
	agentID := fs.String("agent", "", "service principal of the agent")
	userID := fs.String("user", "", "user the agent acts for")
	fs.Parse(args)
	if *agentID == "" || *userID == "" {
		return errors.New("-agent and -user are required")
	}
	ctx := context.Background()
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	rt, err := cfg.Build(ctx)
	if err != nil {
		return err
	}
	defer rt.Audit.Close()
	agent, err := rt.Directory.Principal(*agentID)
	if err != nil {
		return err
	}
	if agent.Kind != model.KindServicePrincipal {
		return errors.New("-agent must be a service principal")
	}
	user, err := rt.Directory.Principal(*userID)
	if err != nil {
		return err
	}
	agent.OnBehalfOf = &user
	svc := &brain.Service{Authz: rt.Authz, Audit: rt.Audit}
	if cfg.Trino.URL != "" {
		svc.Querier = brain.TrinoQuerier{URL: cfg.Trino.URL}
	}
	mcpserver.Version = version
	return mcpserver.New(svc, agent, cfg.ToolsFor(*agentID)).Run(ctx, &mcp.StdioTransport{})
}

func validatePolicies(args []string) error {
	fs := flag.NewFlagSet("validate-policies", flag.ExitOnError)
	classes := fs.String("classes", "", "comma-separated data classes, lowest first (default: public,internal,confidential,personal,restricted)")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("give one policy file")
	}
	src, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	ladder := model.DefaultLadder
	if *classes != "" {
		ladder = splitComma(*classes)
	}
	set, err := policy.Parse(src, ladder)
	if err != nil {
		return err
	}
	fmt.Printf("ok: %d policies, version %s\n", len(set.Policies()), set.Version())
	return nil
}

func splitComma(s string) model.Ladder {
	var out model.Ladder
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	return out
}

func auditVerify(args []string) error {
	fs := flag.NewFlagSet("audit-verify", flag.ExitOnError)
	db := fs.String("db", "ostrog-audit.db", "audit database")
	fs.Parse(args)
	l, err := audit.Open(*db)
	if err != nil {
		return err
	}
	defer l.Close()
	seq, err := l.Verify(context.Background())
	if err != nil {
		return err
	}
	if seq != 0 {
		return fmt.Errorf("audit chain broken at record %d", seq)
	}
	fmt.Println("ok: audit chain intact")
	return nil
}
