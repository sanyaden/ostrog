// Command ostrog runs the governance layer for Unity Catalog OSS.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sanyaden/ostrog/internal/api"
	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/brain"
	"github.com/sanyaden/ostrog/internal/config"
	"github.com/sanyaden/ostrog/internal/gateway"
	"github.com/sanyaden/ostrog/internal/mcpserver"
	"github.com/sanyaden/ostrog/internal/metrics"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/policy"
)

var version = "dev"

const usage = `ostrog: open governance layer for Unity Catalog OSS

Usage:
  ostrog serve -config ostrog.yaml [-audit-db FILE | -audit-postgres-dsn-env ENV_NAME]
  ostrog mcp-stdio -config ostrog.yaml -agent AGENT_ID -user USER_ID
  ostrog validate-policies [-classes c1,c2,...] FILE
  ostrog validate-config -config ostrog.yaml
  ostrog audit-verify -db FILE | -postgres-dsn-env ENV_NAME
  ostrog healthcheck [-url http://127.0.0.1:8181/readyz]
  ostrog version
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "serve":
		err = serve(args[1:])
	case "mcp-stdio":
		err = mcpStdio(args[1:])
	case "validate-policies":
		err = validatePolicies(args[1:], stdout)
	case "validate-config":
		err = validateConfig(args[1:], stdout)
	case "audit-verify":
		err = auditVerify(args[1:], stdout)
	case "healthcheck":
		err = healthcheck(args[1:])
	case "version":
		_, err = fmt.Fprintln(stdout, version)
	default:
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ostrog:", err)
		return 1
	}
	return 0
}

func flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func newServer(addr string, h http.Handler, writeTimeout time.Duration) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
}

func querier(cfg *config.Config) (brain.Querier, error) {
	if cfg.Trino.URL == "" {
		return nil, nil
	}
	pw, err := config.Secret("trino.password_env", cfg.Trino.PasswordEnv, 1)
	if err != nil {
		return nil, err
	}
	return brain.TrinoQuerier{URL: cfg.Trino.URL, ServiceUser: cfg.Trino.ServiceUser, Password: pw}, nil
}

// every runs fn at each interval until ctx is done. A zero interval disables it.
func every(ctx context.Context, interval time.Duration, name string, fn func(context.Context) error) {
	if interval <= 0 {
		return
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := fn(ctx); err != nil {
					slog.Error(name+" failed", "err", err)
				}
			}
		}
	}()
}

// discoverSlowly reads the catalogs of Trino and the connected buckets once the listeners
// answer. Trino may still be starting, so this is tried for a while; afterwards the
// discovery on schedule goes on.
func discoverSlowly(ctx context.Context, rt *config.Runtime) {
	rt.Serving.Store(true)
	wait := 2 * time.Second
	for i := 0; i < 10; i++ {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if res, err := rt.Discover(ctx); err == nil && len(res.Failed) == 0 {
			return
		}
		wait = 20 * time.Second
	}
}

func serve(args []string) error {
	fs := flags("serve")
	cfgPath := fs.String("config", "ostrog.yaml", "configuration file")
	auditDB := fs.String("audit-db", "", "audit database path (overrides audit_db in the configuration)")
	auditPG := fs.String("audit-postgres-dsn-env", "", "environment variable holding a PostgreSQL connection string for the audit log (overrides audit_postgres_dsn_env)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if *auditPG != "" {
		cfg.AuditPostgresDSNEnv = *auditPG
	}
	if *auditDB != "" {
		if cfg.AuditPostgresDSNEnv != "" {
			return errors.New("serve: the audit log is in PostgreSQL (audit_postgres_dsn_env or -audit-postgres-dsn-env), so -audit-db cannot be used as well")
		}
		cfg.AuditDB = *auditDB
	}
	adminToken, err := config.Secret("admin_token_env", cfg.AdminTokenEnv, config.MinSecretLength)
	if err != nil {
		return err
	}
	opaKey, err := config.Secret("trino.opa_path_key_env", cfg.Trino.OPAPathKeyEnv, config.MinSecretLength)
	if err != nil {
		return err
	}
	metricsToken, err := config.Secret("metrics_token_env", cfg.MetricsTokenEnv, config.MinSecretLength)
	if err != nil {
		return err
	}
	q, err := querier(cfg)
	if err != nil {
		return err
	}
	rt, err := cfg.Build(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = rt.Close() }()
	mcpserver.Version = version

	if adminToken == "" {
		slog.Warn("no admin token configured; admin endpoints are disabled")
	}
	if cfg.TLS.CertFile == "" {
		slog.Warn("TLS is not configured; tokens travel in clear text. Use this only on a trusted network or behind a TLS proxy")
	}
	if cfg.Trino.URL != "" && cfg.Trino.ServiceUser == "" {
		slog.Warn("trino.service_user is not set; Trino takes the user name on trust. Use this only when nothing else can reach Trino")
	}
	if cfg.Trino.OPAPathKeyEnv == "" {
		slog.Warn("trino.opa_path_key_env is not set; anything that can reach the API port can ask for access decisions")
	}

	rt.Metrics.Gauge("ostrog_build_info", "The running version, as a label. The value is always 1.", "version").Set(1, version)
	apiHandler := (&api.Server{RT: rt, AdminToken: adminToken, OPAPathKey: opaKey, MetricsToken: metricsToken}).Handler()
	servers := []*http.Server{newServer(cfg.Listen, metrics.HTTP(rt.Metrics, "api", apiHandler), 60*time.Second)}
	if cfg.GuardListen != "" {
		up, err := url.Parse(cfg.UnityCatalog.URL)
		if err != nil {
			return err
		}
		g := gateway.NewGuard(up, rt.Authz, rt.Audit)
		g.AllowPathCredentials = cfg.AllowPathCredentials
		g.Shared = rt.Shared
		servers = append(servers, newServer(cfg.GuardListen, metrics.HTTP(rt.Metrics, "guard", g), 5*time.Minute))
	}
	if cfg.MCPListen != "" {
		svc := &brain.Service{Authz: rt.Authz, Audit: rt.Audit, Querier: q, Files: rt.Uploads}
		servers = append(servers, newServer(cfg.MCPListen, metrics.HTTP(rt.Metrics, "mcp", mcpserver.HTTPHandlerWithDelegation(svc, rt.Authenticate, rt.Delegator(), cfg.ToolsFor)), 5*time.Minute))
	}

	if len(cfg.UnityCatalog.DiscoverCatalogs)+len(cfg.Trino.DiscoverCatalogs)+len(cfg.FileSources) > 0 {
		discover := func(ctx context.Context) error {
			res, err := rt.Discover(ctx)
			if err == nil && len(res.Unclassified) > 0 {
				slog.Warn("tables without a data class stay denied; give their schema a default class or register them", "count", len(res.Unclassified))
			}
			return err
		}
		if err := discover(ctx); err != nil {
			slog.Error("catalog discovery failed; it will be retried", "err", err)
		}
		interval := time.Duration(cfg.UnityCatalog.DiscoverInterval)
		if interval == 0 {
			interval = 5 * time.Minute
		}
		every(ctx, interval, "catalog discovery", discover)
	}
	// Changes other processes stored in the shared database reach this one here.
	every(ctx, config.StoredRefreshInterval, "refresh of stored changes", rt.RefreshStored)
	// So do the reloads, syncs and discoveries asked of another process.
	every(ctx, config.StoredRefreshInterval, "following of other processes' reloads", rt.FollowReloads)
	if rt.Uploads != nil {
		every(ctx, config.PurgeInterval, "removal of deleted files", rt.PurgeUploads)
	}
	every(ctx, time.Duration(cfg.Identity.SyncInterval), "identity sync", func(ctx context.Context) error {
		_, err := rt.SyncDirectory(ctx, false)
		return err
	})

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go func() {
		for range hup {
			if _, err := rt.ReloadPolicies(); err != nil {
				slog.Error("policy reload rejected; previous set stays active", "err", err)
			} else {
				slog.Info("policies reloaded", "version", rt.Policies.Current().Version())
			}
			if rt.Config.Files.ChangeRules == "" {
				continue
			}
			if _, err := rt.ReloadChangeRules(); err != nil {
				slog.Error("change rules rejected; previous set stays active", "err", err)
			} else {
				slog.Info("change rules reloaded", "version", rt.ChangeRules.Current().Version())
			}
		}
	}()

	errc := make(chan error, len(servers))
	for _, s := range servers {
		slog.Info("listening", "addr", s.Addr, "tls", cfg.TLS.CertFile != "")
		go func(s *http.Server) {
			if cfg.TLS.CertFile != "" {
				errc <- s.ListenAndServeTLS(cfg.Path(cfg.TLS.CertFile), cfg.Path(cfg.TLS.KeyFile))
				return
			}
			errc <- s.ListenAndServe()
		}(s)
	}
	if len(cfg.Trino.DiscoverCatalogs)+len(cfg.FileSources) > 0 {
		go discoverSlowly(ctx, rt)
	}
	var result error
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			result = err
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shutdown)
	}
	return result
}

// mcpStdio serves MCP on standard input and output for one agent acting for one user.
// It trusts whoever starts the process: anyone who can run it with the configuration
// can act as that user. Use it for local, single-user setups only.
func mcpStdio(args []string) error {
	fs := flags("mcp-stdio")
	cfgPath := fs.String("config", "ostrog.yaml", "configuration file")
	agentID := fs.String("agent", "", "service principal of the agent")
	userID := fs.String("user", "", "user the agent acts for")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *agentID == "" || *userID == "" {
		return errors.New("-agent and -user are required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	q, err := querier(cfg)
	if err != nil {
		return err
	}
	rt, err := cfg.Build(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = rt.Close() }()
	session := mcpserver.NewSessionID()
	caller := func(context.Context) (brain.Caller, error) {
		agent, err := rt.Directory.Agent(*agentID)
		if err != nil {
			return brain.Caller{}, err
		}
		user, err := rt.Directory.User(*userID)
		if err != nil {
			return brain.Caller{}, err
		}
		agent.OnBehalfOf = &user
		return brain.Caller{Principal: agent, Session: session}, nil
	}
	if _, err := caller(ctx); err != nil {
		return err
	}
	svc := &brain.Service{Authz: rt.Authz, Audit: rt.Audit, Querier: q, Files: rt.Uploads}
	mcpserver.Version = version
	return mcpserver.New(svc, caller, cfg.ToolsFor(*agentID)).Run(ctx, &mcp.StdioTransport{})
}

func validatePolicies(args []string, stdout io.Writer) error {
	fs := flags("validate-policies")
	classes := fs.String("classes", "", "comma-separated data classes, lowest first (default: public,internal,confidential,personal,restricted)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("give one policy file")
	}
	src, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	ladder := model.DefaultLadder
	if *classes != "" {
		ladder = model.Ladder(strings.Split(*classes, ","))
		if err := ladder.Validate(); err != nil {
			return err
		}
	}
	set, err := policy.Parse(src, ladder)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "ok: %d policies, version %s\n", len(set.Policies()), set.Version())
	return err
}

// validateConfig loads the configuration and every governance file, exactly as serve
// does, against an in-memory audit log, and reports what it found.
func validateConfig(args []string, stdout io.Writer) error {
	fs := flags("validate-config")
	cfgPath := fs.String("config", "ostrog.yaml", "configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	// Validation never touches the real audit log, wherever it lives.
	cfg.AuditDB, cfg.AuditPostgresDSNEnv = ":memory:", ""
	rt, err := cfg.Build(context.Background())
	if err != nil {
		return err
	}
	defer func() { _ = rt.Close() }()
	_, err = fmt.Fprintf(stdout, "ok: %d objects, %d policies (version %s), %d connectors\n",
		rt.Objects.Len(), len(rt.Policies.Current().Policies()), rt.Policies.Current().Version(), len(rt.Connectors.Specs()))
	return err
}

func auditVerify(args []string, stdout io.Writer) error {
	fs := flags("audit-verify")
	db := fs.String("db", "ostrog-audit.db", "audit database file (SQLite)")
	pgEnv := fs.String("postgres-dsn-env", "", "environment variable holding the PostgreSQL connection string, when the log lives there")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var l *audit.Log
	if *pgEnv != "" {
		dsn, err := config.Secret("-postgres-dsn-env", *pgEnv, 1)
		if err != nil {
			return err
		}
		if l, err = audit.OpenPostgres(context.Background(), dsn); err != nil {
			return err
		}
	} else {
		if _, err := os.Stat(*db); err != nil {
			return err
		}
		var err error
		if l, err = audit.Open(*db); err != nil {
			return err
		}
	}
	defer func() { _ = l.Close() }()
	res, err := l.Verify(context.Background())
	if err != nil {
		return err
	}
	if res.FirstBroken != 0 {
		return fmt.Errorf("audit chain broken at record %d", res.FirstBroken)
	}
	_, err = fmt.Fprintf(stdout, "ok: audit chain intact, %d records, head %s\n", res.Head.Count, res.Head.Hash)
	return err
}

// healthcheck is for container health checks: the image has no shell and no curl.
func healthcheck(args []string) error {
	fs := flags("healthcheck")
	target := fs.String("url", "http://127.0.0.1:8181/readyz", "readiness URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	u, err := url.Parse(*target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("healthcheck: -url must be an http or https URL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck: %s", resp.Status)
	}
	return nil
}
