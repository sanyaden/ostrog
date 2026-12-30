// Package config loads ostrog's configuration and its governance-as-code files.
package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/catalog"
	"github.com/sanyaden/ostrog/internal/changereq"
	"github.com/sanyaden/ostrog/internal/changerules"
	"github.com/sanyaden/ostrog/internal/connectors"
	"github.com/sanyaden/ostrog/internal/descio"
	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/identity"
	"github.com/sanyaden/ostrog/internal/mcpserver"
	"github.com/sanyaden/ostrog/internal/metrics"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/oidctoken"
	"github.com/sanyaden/ostrog/internal/policy"
	"github.com/sanyaden/ostrog/internal/schemas"
	"github.com/sanyaden/ostrog/internal/shared"
	"github.com/sanyaden/ostrog/internal/tags"
	"github.com/sanyaden/ostrog/internal/uploads"
	"github.com/sanyaden/ostrog/internal/versions"
	"github.com/sanyaden/ostrog/internal/websession"
)

// Duration is a time.Duration written as text ("15m", "1h").
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil || v < 0 {
		return fmt.Errorf("line %d: %q is not a duration such as 15m or 1h", n.Line, n.Value)
	}
	*d = Duration(v)
	return nil
}

// Agent is the MCP configuration of one service principal.
type Agent struct {
	Tools []string `yaml:"tools"`
}

// Config is the main configuration file. Paths are relative to the file.
// Secrets are never written here: each *_env field names an environment variable.
type Config struct {
	Listen      string `yaml:"listen"`       // API and Trino OPA endpoints
	GuardListen string `yaml:"guard_listen"` // credential guard in front of Unity Catalog
	MCPListen   string `yaml:"mcp_listen"`   // MCP over streamable HTTP
	AuditDB     string `yaml:"audit_db"`
	// AuditPostgresDSNEnv names the environment variable that holds a PostgreSQL connection
	// string. When set, the audit log lives there instead of in the SQLite file audit_db,
	// and several ostrog processes may share it.
	AuditPostgresDSNEnv string `yaml:"audit_postgres_dsn_env"`
	// MetricsTokenEnv, when set, makes GET /metrics require this bearer token.
	MetricsTokenEnv string `yaml:"metrics_token_env"`
	// OperatorsGroup names the group whose members run the operator actions (reloading
	// policies and change rules, identity sync, catalog discovery) under their own
	// sign-in. Empty means nobody does: those actions then need the admin token.
	OperatorsGroup string `yaml:"operators_group"`

	// TLS, when set, serves every listener over HTTPS.
	TLS struct {
		CertFile string `yaml:"cert_file"`
		KeyFile  string `yaml:"key_file"`
	} `yaml:"tls"`

	// FileSources are buckets whose files are shown where they lie, read only.
	FileSources []FileSource `yaml:"file_sources"`

	UnityCatalog struct {
		URL      string `yaml:"url"`
		TokenEnv string `yaml:"token_env"`
		// DiscoverCatalogs lists the catalogs whose tables are registered automatically.
		DiscoverCatalogs []string `yaml:"discover_catalogs"`
		// DiscoverTypes adds volumes, functions and models to the tables and views that are
		// registered automatically. A registered volume or model follows the same credential
		// rule as a table, so each type is switched on by name.
		DiscoverTypes    []string `yaml:"discover_types"`
		DiscoverInterval Duration `yaml:"discover_interval"`
	} `yaml:"unity_catalog"`

	Trino struct {
		URL      string            `yaml:"url"`
		Catalogs map[string]string `yaml:"catalogs"`
		// DiscoverCatalogs lists the Trino catalogs whose tables ostrog finds by itself,
		// through Trino's metadata views: databases connected to Trino that Unity Catalog
		// does not know. It needs opa_path_key_env.
		DiscoverCatalogs []string `yaml:"discover_catalogs"`
		// ServiceUser is the identity ostrog uses towards Trino; Trino must authenticate it
		// and ostrog lets only this identity run queries as a user.
		ServiceUser string `yaml:"service_user"`
		PasswordEnv string `yaml:"password_env"`
		// OPAPathKeyEnv names a variable holding a key that must be part of the OPA endpoint path.
		OPAPathKeyEnv string `yaml:"opa_path_key_env"`
	} `yaml:"trino"`

	Identity struct {
		Provider string `yaml:"provider"` // "file" (default) or "scim"
		SCIM     struct {
			URL             string `yaml:"url"`
			TokenEnv        string `yaml:"token_env"`
			UserIDAttribute string `yaml:"user_id_attribute"`
		} `yaml:"scim"`
		SyncInterval Duration `yaml:"sync_interval"`
		TokenTTL     Duration `yaml:"token_ttl"`
		// OIDC, when its issuer is set, makes every listener accept access tokens of
		// that OpenID Connect provider. See OIDC.
		OIDC OIDC `yaml:"oidc"`
		// Delegation, when its issuer is set, makes the MCP listener accept tokens of a
		// trusted agent bus that name both the agent and the person it acts for. See
		// Delegation.
		Delegation Delegation `yaml:"delegation"`
		// OwnTokens says whether ostrog issues and accepts its own opaque tokens
		// (POST /v1/tokens). Unset means yes without OIDC and no with it.
		OwnTokens *bool `yaml:"own_tokens"`
	} `yaml:"identity"`

	AdminTokenEnv        string `yaml:"admin_token_env"`
	GatewayOnlyClass     string `yaml:"gateway_only_class"`
	AllowPathCredentials bool   `yaml:"allow_path_credentials"`

	Files struct {
		Tags      string `yaml:"tags"`
		Directory string `yaml:"directory"`
		Grants    string `yaml:"grants"`
		Objects   string `yaml:"objects"`
		Policies  string `yaml:"policies"`
		// ChangeRules names the rules that decide which permitted changes apply at
		// once and which wait. Without it the built-in rules apply.
		ChangeRules string `yaml:"change_rules"`
		Connectors  string `yaml:"connectors"`
	} `yaml:"files"`

	// Uploads lets people add files through the web interface and the API. It is off
	// until a store is configured: Dir for the server's disk, or S3 for an
	// S3-compatible object store.
	Uploads struct {
		// Store is "disk" or "s3". Left out, it is "disk" when Dir is set and "s3"
		// when only S3 is.
		Store string `yaml:"store"`
		Dir   string `yaml:"dir"`
		S3    struct {
			Endpoint     string `yaml:"endpoint"`
			Region       string `yaml:"region"`
			Bucket       string `yaml:"bucket"`
			Prefix       string `yaml:"prefix"`
			VirtualHost  bool   `yaml:"virtual_host"`
			AccessKeyEnv string `yaml:"access_key_env"`
			SecretKeyEnv string `yaml:"secret_key_env"`
		} `yaml:"s3"`
		MaxBytes   int64    `yaml:"max_bytes"`  // default 100 MiB
		Extensions []string `yaml:"extensions"` // default: csv, tsv, json, jsonl, parquet, txt, md, pdf
		// Grace is how long a deleted file can be restored before it is removed for good.
		Grace Duration `yaml:"grace"` // default 720h (30 days)
	} `yaml:"uploads"`

	// DescriptionsImport limits a CSV of descriptions that a person imports.
	DescriptionsImport struct {
		MaxBytes int64 `yaml:"max_bytes"` // default 1 MiB
		MaxRows  int   `yaml:"max_rows"`  // default 5000
	} `yaml:"descriptions_import"`

	// Agents lists the MCP tools of each service principal. An agent that is not
	// listed gets no tools.
	Agents map[string]Agent `yaml:"agents"`

	dir string
}

// DirectoryFile is the static identity snapshot plus service principals.
type DirectoryFile struct {
	identity.Snapshot `yaml:",inline"`
	ServicePrincipals []identity.ServicePrincipal `yaml:"service_principals"`
}

// MinSecretLength is the shortest admin token or OPA path key that is accepted.
const MinSecretLength = 24

// Load reads and validates the configuration file.
func Load(path string) (*Config, error) {
	var c Config
	if err := readYAML(path, &c); err != nil {
		return nil, err
	}
	c.dir = filepath.Dir(path)
	if c.Listen == "" {
		c.Listen = ":8181"
	}
	if c.AuditDB == "" {
		c.AuditDB = "ostrog-audit.db"
	}
	return &c, c.validate()
}

func (c *Config) validate() error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if (c.TLS.CertFile == "") != (c.TLS.KeyFile == "") {
		fail("tls: cert_file and key_file must be set together")
	}
	for name, raw := range map[string]string{"unity_catalog.url": c.UnityCatalog.URL, "trino.url": c.Trino.URL, "identity.scim.url": c.Identity.SCIM.URL} {
		if raw == "" {
			continue
		}
		if u, err := url.Parse(raw); err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			fail("%s: %q is not an http or https URL", name, raw)
		}
	}
	if c.GuardListen != "" && c.UnityCatalog.URL == "" {
		fail("guard_listen needs unity_catalog.url")
	}
	if len(c.UnityCatalog.DiscoverCatalogs) > 0 && c.UnityCatalog.URL == "" {
		fail("unity_catalog.discover_catalogs needs unity_catalog.url")
	}
	for _, cat := range c.UnityCatalog.DiscoverCatalogs {
		if !model.ValidName(cat, 1, 1) {
			fail("unity_catalog.discover_catalogs: invalid catalog %q", cat)
		}
	}
	for _, kind := range c.UnityCatalog.DiscoverTypes {
		if kind != catalog.TypeVolume && kind != catalog.TypeFunction && kind != catalog.TypeModel {
			fail("unity_catalog.discover_types: %q is not one of volume, function, model", kind)
		}
	}
	for _, tc := range c.Trino.DiscoverCatalogs {
		if c.Trino.Catalogs[tc] == "" {
			fail("trino.discover_catalogs: %q is not in trino.catalogs", tc)
		}
		if c.Trino.OPAPathKeyEnv == "" || c.Trino.URL == "" {
			fail("trino.discover_catalogs needs trino.url and trino.opa_path_key_env")
		}
	}
	c.checkSources(fail)
	for tc, uc := range c.Trino.Catalogs {
		if !model.ValidName(tc, 1, 1) || !model.ValidName(uc, 1, 1) {
			fail("trino.catalogs: invalid mapping %q: %q", tc, uc)
		}
	}
	if c.OperatorsGroup != "" && !model.ValidID(c.OperatorsGroup) {
		return fmt.Errorf("operators_group %q is not a valid group id", c.OperatorsGroup)
	}
	if c.Trino.ServiceUser != "" && !model.ValidID(c.Trino.ServiceUser) {
		fail("trino.service_user: invalid id %q", c.Trino.ServiceUser)
	}
	if (c.Trino.ServiceUser == "") != (c.Trino.PasswordEnv == "") {
		fail("trino: service_user and password_env must be set together")
	}
	switch c.Identity.Provider {
	case "", "file":
		if c.Identity.SCIM.URL != "" {
			fail("identity.scim is set but identity.provider is not \"scim\"")
		}
	case "scim":
		if c.Identity.SCIM.URL == "" {
			fail("identity.provider scim needs identity.scim.url")
		}
		switch c.Identity.SCIM.UserIDAttribute {
		case "", "userName", "id", "externalId":
		default:
			fail("identity.scim.user_id_attribute must be userName, id or externalId")
		}
	default:
		fail("identity.provider must be \"file\" or \"scim\", got %q", c.Identity.Provider)
	}
	for _, msg := range c.Identity.OIDC.problems() {
		fail("identity.oidc: %s", msg)
	}
	for _, msg := range c.Identity.Delegation.problems(c.Identity.OIDC.Issuer) {
		fail("identity.%s", msg)
	}
	if ttl := time.Duration(c.Identity.TokenTTL); ttl > identity.MaxTokenTTL {
		fail("identity.token_ttl must be at most %s", identity.MaxTokenTTL)
	}
	for id, a := range c.Agents {
		if !model.ValidID(id) {
			fail("agents: invalid id %q", id)
		}
		for _, t := range a.Tools {
			if !mcpserver.KnownTool(t) {
				fail("agents.%s: unknown tool %q", id, t)
			}
		}
	}
	return errors.Join(errs...)
}

// Path resolves a path relative to the config file.
func (c *Config) Path(p string) string {
	if p == "" || filepath.IsAbs(p) || p == ":memory:" {
		return p
	}
	return filepath.Join(c.dir, p)
}

// Secret reads the secret named by an *_env field. An unset variable is an error
// when the field is set, so a missing secret never silently disables protection.
func Secret(field, env string, minLen int) (string, error) {
	if env == "" {
		return "", nil
	}
	v := os.Getenv(env)
	if v == "" {
		return "", fmt.Errorf("%s: environment variable %s is empty", field, env)
	}
	if len(v) < minLen {
		return "", fmt.Errorf("%s: the value of %s must be at least %d characters", field, env, minLen)
	}
	return v, nil
}

func readYAML(path string, out any) error {
	b, err := os.ReadFile(path) // #nosec G304 -- configuration paths come from the operator
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// Runtime is the wired set of services.
type Runtime struct {
	Config    *Config
	Audit     *audit.Log
	Directory *identity.Directory
	Grants    *grants.Store
	Objects   *tags.Registry
	Policies  *policy.Store
	// Uploads takes and serves uploaded files; nil when uploads are not configured.
	Uploads *uploads.Service
	// Descriptions exports and imports descriptions as CSV.
	Descriptions *descio.Service
	// ChangeRules holds the change rules in force.
	ChangeRules *changerules.Store
	Connectors  *connectors.Registry
	Authz       *authz.Authorizer
	Catalog     *catalog.Client // nil when no Unity Catalog is configured
	Metrics     *metrics.Registry

	operations  *metrics.Counter
	lastSuccess *metrics.Gauge

	provider identity.Provider   // nil for the file provider
	verifier *oidctoken.Verifier // nil when no OpenID Connect provider is configured
	// delegation validates tokens of a trusted agent bus. Nil when none is configured.
	delegation *oidctoken.Verifier
	// Versions keeps every accepted change to an object's metadata, beside the audit log.
	// Requests keeps the changes people asked for, beside the audit log.
	Requests    *changereq.Service
	Versions    *versions.Store
	lastVersion int64
	versionMu   sync.Mutex
	// Sessions signs people in to the web interface. Nil when that is not configured.
	Sessions *websession.Manager
	// Shared holds the state all processes of one deployment see: sign-ins in progress
	// and sessions of the web interface.
	Shared *shared.Store
	syncMu sync.Mutex
	// Schemas keeps what people set about schemas, beside the audit log.
	Schemas *schemas.Store
	seen    seen
	// Serving is set once the listeners answer. Trino asks the gateway for permission to
	// read the metadata views, and a large bucket takes a while to look through, so
	// before that the discovery leaves both alone.
	Serving atomic.Bool

	followMu sync.Mutex
	follows  map[string]*following
}

// sys writes a system event to the audit log. A failure is logged loudly: governance
// changes made while the audit log is down are visible in the service log at least.
func (rt *Runtime) sys(action, actor, object, detail string) {
	if actor == "" {
		actor = "ostrog"
	}
	var d []byte
	if detail != "" {
		d, _ = json.Marshal(map[string]string{"detail": detail})
	}
	if len(object) > 512 {
		object = object[:512]
	}
	if err := rt.Audit.Write(context.Background(), audit.Record{Actor: actor, Action: action, Object: object, Details: d}); err != nil {
		slog.Error("audit write failed", "action", action, "object", object, "err", err)
	}
}

// objectEvent records a change to an object. An accepted change carries the request id
// its stored version carries too.
func (rt *Runtime) objectEvent(e tags.Event) {
	if e.RequestID == "" {
		rt.sys(e.Action, e.Actor, e.Object, e.Detail)
		return
	}
	actor := e.Actor
	if actor == "" {
		actor = "ostrog"
	}
	d, _ := json.Marshal(map[string]string{"detail": e.Detail})
	rec := audit.Record{Actor: actor, Action: e.Action, Object: e.Object, RequestID: e.RequestID, Details: d}
	if err := rt.Audit.Write(context.Background(), rec); err != nil {
		slog.Error("audit write failed", "action", e.Action, "object", e.Object, "err", err)
	}
}

func storedChanges(in []tags.FieldChange) []versions.Change {
	out := make([]versions.Change, len(in))
	for i, c := range in {
		out[i] = versions.Change{Field: c.Field, Old: c.Old, New: c.New}
	}
	return out
}

// RefreshStored brings the objects to the state of the stored changes: all of them at
// start, and afterwards those that other processes stored since the last call.
func (rt *Runtime) RefreshStored(ctx context.Context) error {
	rt.versionMu.Lock()
	defer rt.versionMu.Unlock()
	vs, err := rt.Versions.After(ctx, rt.lastVersion)
	if err != nil {
		return err
	}
	for _, v := range vs {
		changes := make([]tags.FieldChange, len(v.Changes))
		for i, c := range v.Changes {
			changes[i] = tags.FieldChange{Field: c.Field, Old: c.Old, New: c.New}
		}
		rt.Objects.ApplyStored(v.Object, changes)
		rt.lastVersion = v.ID
	}
	if err := rt.refreshSchemas(ctx); err != nil {
		return err
	}
	if rt.Grants != nil {
		if err := rt.Grants.Refresh(ctx); err != nil {
			return err
		}
	}
	if rt.Uploads != nil {
		// Files other processes took. One that cannot be registered here is reported
		// and does not hold back the rest.
		return rt.Uploads.Load(ctx)
	}
	return nil
}

// uploadStore says which store keeps uploaded files: "disk", "s3", or "" when uploads
// are not configured.
func (c *Config) uploadStore() string {
	switch {
	case c.Uploads.Store != "":
		return c.Uploads.Store
	case c.Uploads.Dir != "":
		return "disk"
	case c.Uploads.S3.Endpoint != "" || c.Uploads.S3.Bucket != "":
		return "s3"
	}
	return ""
}

func (c *Config) openUploadStore(kind string) (uploads.Store, error) {
	switch kind {
	case "disk":
		if c.Uploads.Dir == "" {
			return nil, errors.New("uploads.store is disk, so uploads.dir must name the directory")
		}
		return uploads.NewDir(c.Path(c.Uploads.Dir))
	case "s3":
		s3 := c.Uploads.S3
		if s3.AccessKeyEnv == "" || s3.SecretKeyEnv == "" {
			return nil, errors.New("uploads.s3 needs access_key_env and secret_key_env: the names of the environment variables that hold the keys")
		}
		access, err := Secret("uploads.s3.access_key_env", s3.AccessKeyEnv, 1)
		if err != nil {
			return nil, err
		}
		secret, err := Secret("uploads.s3.secret_key_env", s3.SecretKeyEnv, 1)
		if err != nil {
			return nil, err
		}
		return uploads.NewS3(uploads.S3Config{Endpoint: s3.Endpoint, Region: s3.Region, Bucket: s3.Bucket, Prefix: s3.Prefix, VirtualHost: s3.VirtualHost, AccessKey: access, SecretKey: secret})
	}
	return nil, fmt.Errorf("uploads.store must be disk or s3, not %q", kind)
}

// PurgeUploads removes for good the deleted files whose grace period has ended.
func (rt *Runtime) PurgeUploads(ctx context.Context) error {
	if rt.Uploads == nil {
		return nil
	}
	_, err := rt.Uploads.Purge(ctx)
	rt.ran("uploads_purge", err)
	return err
}

// PurgeInterval is how often a process looks for deleted files to remove.
const PurgeInterval = 10 * time.Minute

// StoredRefreshInterval is how often a process looks for changes other processes stored.
const StoredRefreshInterval = 5 * time.Second

// openAudit opens the audit log where the configuration says it lives.
func (c *Config) openAudit(ctx context.Context) (*audit.Log, error) {
	if c.AuditPostgresDSNEnv == "" {
		return audit.Open(c.Path(c.AuditDB))
	}
	dsn, err := Secret("audit_postgres_dsn_env", c.AuditPostgresDSNEnv, 1)
	if err != nil {
		return nil, err
	}
	return audit.OpenPostgres(ctx, dsn)
}

// component is the part of an audit action before its first dot: gateway, guard, mcp and
// so on. Anything unexpected is counted as "other", so the label stays small.
func component(action string) string {
	name, _, _ := strings.Cut(action, ".")
	if name == "" || len(name) > 24 {
		return "other"
	}
	for _, c := range name {
		if (c < 'a' || c > 'z') && c != '_' {
			return "other"
		}
	}
	return name
}

// instrument registers the service's metrics. Labels never carry a user, an object or
// a query: metrics are for operating the service, the audit log is for who did what.
func (rt *Runtime) instrument() {
	m := rt.Metrics
	records := m.Counter("ostrog_audit_records_total", "Audit records written, by component (the part of the action before the dot) and decision.", "component", "decision")
	failures := m.Counter("ostrog_audit_append_errors_total",
		"Audit records that were not written, so the action was refused. reason is canceled when the caller went away or timed out, failed for everything else: alert on failed.", "reason")
	failures.Add(0, "failed")
	failures.Add(0, "canceled")
	took := m.Histogram("ostrog_audit_append_duration_seconds", "Time to write one audit record.", nil)
	rt.Audit.Observe(func(r audit.Record, d time.Duration, err error) {
		took.Observe(d.Seconds())
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				failures.Inc("canceled")
			} else {
				failures.Inc("failed")
			}
			return
		}
		decision := r.Decision
		switch decision {
		case "allow", "deny", "error":
		default:
			decision = "none"
		}
		records.Inc(component(r.Action), decision)
	})
	rt.operations = m.Counter("ostrog_operations_total", "Background and administrative operations, by operation and result.", "operation", "result")
	rt.lastSuccess = m.Gauge("ostrog_operation_last_success_timestamp_seconds", "Unix time of the last successful run of an operation.", "operation")
	m.Gauge("ostrog_audit_backend", "Where the audit log is stored, as a label. The value is always 1.", "backend").Set(1, rt.Audit.Backend())
	m.GaugeFunc("ostrog_registered_objects", "Objects registered with a data class.", func() float64 {
		if rt.Objects == nil {
			return 0
		}
		return float64(rt.Objects.Len())
	})
	m.GaugeFunc("ostrog_policies", "Policies in the active policy set.", func() float64 {
		if rt.Policies == nil || rt.Policies.Current() == nil {
			return 0
		}
		return float64(len(rt.Policies.Current().Policies()))
	})
}

// ran counts one run of an operation.
func (rt *Runtime) ran(operation string, err error) {
	if err != nil {
		rt.operations.Inc(operation, "error")
		return
	}
	rt.operations.Inc(operation, "ok")
	rt.lastSuccess.Set(float64(time.Now().Unix()), operation)
}

// Build loads every governance file and wires the services. Any invalid file stops startup.
func (c *Config) Build(ctx context.Context) (rt *Runtime, err error) {
	log, err := c.openAudit(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = log.Close()
		}
	}()
	rt = &Runtime{Config: c, Audit: log, Metrics: metrics.New()}
	rt.instrument()

	var tcfg tags.Config
	if c.Files.Tags != "" {
		if err := readYAML(c.Path(c.Files.Tags), &tcfg); err != nil {
			return nil, err
		}
	}
	if rt.Objects, err = tags.NewRegistry(tcfg, rt.objectEvent); err != nil {
		return nil, fmt.Errorf("tags: %w", err)
	}
	if rt.Versions, err = versions.Open(ctx, rt.Audit.DB(), rt.Audit.Backend() == "postgres"); err != nil {
		return nil, err
	}
	if rt.Schemas, err = schemas.Open(ctx, rt.Audit.DB(), rt.Audit.Backend() == "postgres"); err != nil {
		return nil, err
	}
	// What every process of the deployment has to see lives beside the audit log.
	if rt.Shared, err = shared.Open(ctx, rt.Audit.DB(), rt.Audit.Backend() == "postgres"); err != nil {
		return nil, err
	}
	if err := rt.startFollowing(ctx); err != nil {
		return nil, err
	}
	rt.Objects.PersistWith(func(e tags.Event) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := rt.Versions.AppendFor(ctx, e.Object, e.Actor, e.Requester, e.RequestID, storedChanges(e.Changes))
		return err
	})
	// Objects registered below, and later by discovery, come up in the state of the
	// stored changes.
	if err := rt.RefreshStored(ctx); err != nil {
		return nil, fmt.Errorf("stored changes: %w", err)
	}
	if c.GatewayOnlyClass != "" {
		if err := rt.Objects.Classes().Check(c.GatewayOnlyClass); err != nil {
			return nil, fmt.Errorf("gateway_only_class: %w", err)
		}
	}

	rt.Directory = identity.NewDirectory(func(e identity.Event) { rt.sys(e.Action, "", e.Object, e.Detail) })
	rt.Directory.TokenTTL = time.Duration(c.Identity.TokenTTL)
	rt.Directory.Shared = rt.Shared
	rt.verifier = c.Identity.OIDC.verifier()
	rt.delegation = c.Identity.Delegation.verifier()
	if rt.Sessions, err = rt.sessions(); err != nil {
		return nil, err
	}
	if c.Identity.Provider == "scim" {
		tok, err := Secret("identity.scim.token_env", c.Identity.SCIM.TokenEnv, 1)
		if err != nil {
			return nil, err
		}
		rt.provider = identity.SCIMProvider{BaseURL: c.Identity.SCIM.URL, Token: tok, UserIDAttribute: c.Identity.SCIM.UserIDAttribute}
	}
	if c.Files.Directory != "" || rt.provider != nil {
		if _, err := rt.SyncDirectory(ctx, false); err != nil {
			return nil, err
		}
	}

	rt.Grants = grants.NewStore(rt.Directory.CanReceiveGrant, func(e grants.Event) { rt.sys(e.Action, e.Actor, e.Object, e.Detail) })
	if c.Files.Grants != "" {
		var seed grants.Seed
		if err := readYAML(c.Path(c.Files.Grants), &seed); err != nil {
			return nil, err
		}
		if err := rt.Grants.Load(seed); err != nil {
			return nil, fmt.Errorf("grants: %w", err)
		}
	}
	// Grants and owners changed at run time win over the file, like any stored change.
	if err := rt.Grants.StoreIn(ctx, rt.Audit.DB(), rt.Audit.Backend() == "postgres", func(ctx context.Context, e grants.Event) error {
		d, _ := json.Marshal(map[string]string{"detail": e.Detail})
		return rt.Audit.Write(ctx, audit.Record{Actor: e.Actor, Action: e.Action, Object: e.Object, Decision: "allow", Details: d})
	}); err != nil {
		return nil, fmt.Errorf("stored grants: %w", err)
	}

	if c.Files.Objects != "" {
		var objs struct {
			Objects []model.Resource `yaml:"objects"`
		}
		if err := readYAML(c.Path(c.Files.Objects), &objs); err != nil {
			return nil, err
		}
		for _, o := range objs.Objects {
			if _, err := rt.Objects.Register(o); err != nil {
				return nil, fmt.Errorf("object %s: %w", o.Name, err)
			}
		}
	}

	rt.Policies = policy.NewStore(rt.Objects.Classes())
	if c.Files.Policies != "" {
		if _, err := rt.ReloadPolicies(); err != nil {
			return nil, err
		}
	}

	rt.Connectors = connectors.NewRegistry(rt.Directory, rt.Objects, func(e connectors.Event) { rt.sys(e.Action, e.Actor, e.Object, e.Detail) })
	if c.Files.Connectors != "" {
		var cs struct {
			Connectors []connectors.Spec `yaml:"connectors"`
		}
		if err := readYAML(c.Path(c.Files.Connectors), &cs); err != nil {
			return nil, err
		}
		for _, s := range cs.Connectors {
			if err := rt.Connectors.Register(s); err != nil {
				return nil, fmt.Errorf("connector %s: %w", s.ID, err)
			}
		}
	}

	rt.Authz = &authz.Authorizer{Grants: rt.Grants, Objects: rt.Objects, Policies: rt.Policies, GatewayOnlyClass: c.GatewayOnlyClass}
	if rt.Requests, err = changereq.New(ctx, rt.Audit.DB(), rt.Audit.Backend() == "postgres", rt.Authz, func(action, actor, object, decision, detail string) {
		d, _ := json.Marshal(map[string]string{"detail": detail})
		if err := rt.Audit.Write(context.Background(), audit.Record{Actor: actor, Action: action, Object: object, Decision: decision, Details: d}); err != nil {
			slog.Error("audit write failed", "action", action, "object", object, "err", err)
		}
	}); err != nil {
		return nil, err
	}
	rt.ChangeRules = changerules.NewStore(rt.Objects.Classes())
	rt.Requests.Rules = rt.ChangeRules
	if kind := c.uploadStore(); kind != "" {
		store, err := c.openUploadStore(kind)
		if err != nil {
			return nil, err
		}
		rt.Uploads, err = uploads.New(ctx, rt.Audit.DB(), rt.Audit.Backend() == "postgres", rt.Authz, store, func(ctx context.Context, action, actor, object, decision, detail string) error {
			d, _ := json.Marshal(map[string]string{"detail": detail})
			return rt.Audit.Write(ctx, audit.Record{Actor: actor, Action: action, Object: object, Decision: decision, Details: d})
		})
		if err != nil {
			return nil, err
		}
		rt.Uploads.MaxBytes, rt.Uploads.Extensions, rt.Uploads.Grace = c.Uploads.MaxBytes, c.Uploads.Extensions, time.Duration(c.Uploads.Grace)
		rt.Requests.Files = rt.Uploads
		if err := rt.connectSources(); err != nil {
			return nil, err
		}
		if err := rt.Uploads.Load(ctx); err != nil {
			// A stored file that no longer fits the configuration stays closed; the
			// service still starts.
			slog.Error("some uploaded files could not be registered", "err", err)
		}
	}
	rt.Descriptions = &descio.Service{Authz: rt.Authz, Requests: rt.Requests, MaxBytes: c.DescriptionsImport.MaxBytes, MaxRows: c.DescriptionsImport.MaxRows, Record: rt.Requests.Record}
	if c.Files.ChangeRules != "" {
		if _, err := rt.ReloadChangeRules(); err != nil {
			return nil, err
		}
	}

	if c.UnityCatalog.URL != "" {
		tok, err := Secret("unity_catalog.token_env", c.UnityCatalog.TokenEnv, 1)
		if err != nil {
			return nil, err
		}
		rt.Catalog = catalog.New(c.UnityCatalog.URL, tok)
	}
	return rt, nil
}

// Close releases the runtime's resources.
func (rt *Runtime) Close() error { return rt.Audit.Close() }

// SyncDirectory syncs users and groups from the identity provider (or the directory file)
// and then registers the service principals from the directory file.
func (rt *Runtime) SyncDirectory(ctx context.Context, force bool) (identity.SyncResult, error) {
	res, err := rt.syncDirectory(ctx, force)
	rt.ran("identity_sync", err)
	return res, err
}

// SyncDirectoryEverywhere runs the sync here and has the other processes run theirs.
func (rt *Runtime) SyncDirectoryEverywhere(ctx context.Context, force bool) (identity.SyncResult, error) {
	res, err := rt.SyncDirectory(ctx, force)
	if err == nil {
		rt.announce(followSync, "")
	}
	return res, err
}

// DiscoverEverywhere runs the discovery here and has the other processes run theirs.
func (rt *Runtime) DiscoverEverywhere(ctx context.Context) (DiscoveryResult, error) {
	res, err := rt.Discover(ctx)
	if err == nil {
		rt.announce(followDiscovery, "")
	}
	return res, err
}

func (rt *Runtime) syncDirectory(ctx context.Context, force bool) (identity.SyncResult, error) {
	rt.syncMu.Lock()
	defer rt.syncMu.Unlock()
	var df DirectoryFile
	if rt.Config.Files.Directory != "" {
		if err := readYAML(rt.Config.Path(rt.Config.Files.Directory), &df); err != nil {
			return identity.SyncResult{}, err
		}
	}
	var p identity.Provider = identity.StaticProvider{Snap: df.Snapshot}
	if rt.provider != nil {
		if len(df.Users) > 0 {
			return identity.SyncResult{}, errors.New("directory file lists users, but users come from the identity provider; keep only service_principals in the file")
		}
		p = rt.provider
	}
	sync := rt.Directory.Sync
	if force {
		sync = rt.Directory.ForceSync
	}
	res := sync(ctx, p)
	if res.Failed {
		return res, fmt.Errorf("directory sync: %s", res.Error)
	}
	for _, sp := range df.ServicePrincipals {
		if err := rt.Directory.RegisterServicePrincipal(sp); err != nil {
			return res, fmt.Errorf("service principal %s: %w", sp.ID, err)
		}
	}
	return res, nil
}

// ReloadPolicies re-reads the policy file. An invalid file leaves the active set in force.
// Both outcomes are written to the audit log.
func (rt *Runtime) ReloadPolicies() (*policy.Set, error) {
	set, err := rt.reloadPolicies()
	rt.ran("policy_reload", err)
	if err == nil {
		rt.announce(followPolicies, set.Version()) // the other processes follow
	}
	return set, err
}

func (rt *Runtime) reloadPolicies() (*policy.Set, error) {
	src, err := os.ReadFile(rt.Config.Path(rt.Config.Files.Policies))
	if err != nil {
		return nil, err
	}
	recorded := false
	set, err := rt.Policies.ApplyIf(src, func(set *policy.Set) error {
		// The new version goes on record before it takes effect: no audit, no change.
		recorded = true
		if werr := rt.Audit.Write(context.Background(), audit.Record{Actor: "ostrog", Action: "policy.apply", Decision: "allow", Object: set.Version()}); werr != nil {
			return fmt.Errorf("the audit log is unavailable, so the change was not applied: %w", werr)
		}
		return nil
	})
	if err != nil {
		if !recorded {
			d, _ := json.Marshal(map[string]string{"error": clip(err.Error(), 4000), "active": rt.Policies.Current().Version()})
			if werr := rt.Audit.Write(context.Background(), audit.Record{Actor: "ostrog", Action: "policy.apply", Decision: "deny", Details: d}); werr != nil {
				slog.Error("audit write failed", "action", "policy.apply", "err", werr)
			}
		}
		return nil, fmt.Errorf("policies: %w", err)
	}
	return set, nil
}

// ReloadChangeRules re-reads the change rules. An invalid file, or one whose tests fail,
// leaves the set in force as it was. Both outcomes are written to the audit log.
func (rt *Runtime) ReloadChangeRules() (*changerules.Set, error) {
	if rt.Config.Files.ChangeRules == "" {
		return nil, errors.New("change rules: no rule file is configured (files.change_rules); the built-in rules apply")
	}
	set, err := rt.reloadChangeRules()
	rt.ran("change_rules_reload", err)
	if err == nil {
		rt.announce(followChangeRules, set.Version())
	}
	return set, err
}

func (rt *Runtime) reloadChangeRules() (*changerules.Set, error) {
	src, err := os.ReadFile(rt.Config.Path(rt.Config.Files.ChangeRules))
	if err != nil {
		return nil, err
	}
	recorded := false
	set, err := rt.ChangeRules.ApplyIf(src, func(set *changerules.Set) error {
		// The new version goes on record before it takes effect: no audit, no change.
		recorded = true
		if werr := rt.Audit.Write(context.Background(), audit.Record{Actor: "ostrog", Action: "change_rules.apply", Decision: "allow", Object: set.Version()}); werr != nil {
			return fmt.Errorf("the audit log is unavailable, so the change was not applied: %w", werr)
		}
		return nil
	})
	if err != nil {
		if !recorded {
			d, _ := json.Marshal(map[string]string{"error": clip(err.Error(), 4000), "active": rt.ChangeRules.Current().Version()})
			if werr := rt.Audit.Write(context.Background(), audit.Record{Actor: "ostrog", Action: "change_rules.apply", Decision: "deny", Details: d}); werr != nil {
				slog.Error("audit write failed", "action", "change_rules.apply", "err", werr)
			}
		}
		return nil, fmt.Errorf("change rules: %w", err)
	}
	return set, nil
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// DiscoveryResult reports one discovery run.
type DiscoveryResult struct {
	Registered   int      `json:"registered"`
	Updated      int      `json:"updated"`
	Unclassified []string `json:"unclassified,omitempty"` // found, but the schema has no default class: still denied
	Invalid      int      `json:"invalid"`                // names ostrog cannot govern
	Schemas      int      `json:"schemas"`                // schemas seen, empty ones included
	Conflicts    []string `json:"conflicts,omitempty"`    // the name belongs to a registered object of another type
	Failed       []string `json:"failed,omitempty"`       // Trino catalogs and buckets that could not be read
	Partial      []string `json:"partial,omitempty"`      // buckets that hold more files than are shown

	found   map[string]Found
	schemas map[string]string
}

// Discover registers the tables and views of the configured catalogs that Unity Catalog
// knows, and the volumes, functions and models when discover_types names them.
// A new object takes the default class of its schema; with no default it stays
// unregistered, which means denied and gateway-only, and is reported. For a table that
// is registered already, discovery only adds columns that were not known and fills in
// types; classes, tags and owners are never changed by discovery.
func (rt *Runtime) Discover(ctx context.Context) (DiscoveryResult, error) {
	res, err := rt.discover(ctx)
	rt.ran("catalog_discovery", err)
	return res, err
}

func (rt *Runtime) discover(ctx context.Context) (DiscoveryResult, error) {
	res := DiscoveryResult{found: map[string]Found{}, schemas: map[string]string{}}
	if rt.Catalog == nil && len(rt.Config.Trino.DiscoverCatalogs)+len(rt.Config.FileSources) == 0 {
		return res, errors.New("unity catalog is not configured")
	}
	if rt.Catalog != nil {
		for _, cat := range rt.Config.UnityCatalog.DiscoverCatalogs {
			names, err := rt.Catalog.ListSchemas(ctx, cat)
			if err != nil {
				return res, err
			}
			for _, schema := range names {
				if err := rt.discoverSchema(ctx, cat+"."+schema, &res); err != nil {
					return res, err
				}
			}
		}
	}
	for _, tc := range rt.Config.Trino.DiscoverCatalogs {
		if !rt.Serving.Load() {
			rt.keepSeen(rt.Config.Trino.Catalogs[tc], &res)
			continue
		}
		if err := rt.discoverTrino(ctx, tc, &res); err != nil {
			// A database that is down does not hold back the rest; what was known about
			// it stays.
			slog.Warn("a catalog of Trino could not be read", "catalog", tc, "err", err)
			res.Failed = append(res.Failed, tc)
			rt.keepSeen(rt.Config.Trino.Catalogs[tc], &res)
		}
	}
	rt.discoverFiles(ctx, &res)
	sort.Strings(res.Unclassified)
	sort.Strings(res.Conflicts)
	res.Schemas = len(res.schemas)
	rt.seen.set(res.schemas, res.found)
	rt.sys("catalog.discover", "", "", fmt.Sprintf("registered %d, updated %d, unclassified %d, invalid %d, conflicts %d", res.Registered, res.Updated, len(res.Unclassified), res.Invalid, len(res.Conflicts)))
	return res, nil
}

// discoverSchema registers what one schema (catalog.schema) holds, of the configured types.
func (rt *Runtime) discoverSchema(ctx context.Context, full string, res *DiscoveryResult) error {
	cat, schema, _ := model.SplitName(full)
	if model.ValidName(full, 2, 2) {
		res.schemas[full] = SourceUnity
	}
	tables, err := rt.Catalog.ListTables(ctx, cat, schema)
	if err != nil {
		return err
	}
	for _, t := range tables {
		name := full + "." + t.Name
		// The listing may omit columns; ask for the table itself.
		if model.ValidName(name, 3, 3) {
			if one, err := rt.Catalog.GetTable(ctx, name); err == nil {
				t = one
			}
		}
		rt.found(model.Resource{Name: name, Type: t.Type(), Comment: t.Comment}, "", t.Columns, res)
	}
	for _, kind := range rt.Config.UnityCatalog.DiscoverTypes {
		var list func(context.Context, string, string) ([]catalog.Asset, error)
		switch kind {
		case catalog.TypeVolume:
			list = rt.Catalog.ListVolumes
		case catalog.TypeFunction:
			list = rt.Catalog.ListFunctions
		case catalog.TypeModel:
			list = rt.Catalog.ListModels
		default:
			continue
		}
		assets, err := list(ctx, cat, schema)
		if errors.Is(err, catalog.ErrNotFound) {
			continue // this server has no such objects at all
		}
		if err != nil {
			return err
		}
		for _, a := range assets {
			rt.found(model.Resource{Name: full + "." + a.Name, Type: kind, Comment: a.Comment}, "", a.Columns, res)
		}
	}
	return nil
}

// found registers one object of the catalog, or adds to it what was not known.
func (rt *Runtime) found(o model.Resource, title string, columns []catalog.Column, res *DiscoveryResult) {
	name, kind := o.Name, o.Type
	if !model.ValidName(name, 3, 3) {
		res.Invalid++
		return
	}
	cur, known := rt.Objects.Get(name)
	if !known {
		cat, schema, _ := model.SplitName(name)
		if rt.Objects.SchemaDefault(cat+"."+schema) == "" {
			res.Unclassified = append(res.Unclassified, name)
			res.found[name] = Found{Name: name, Type: kind, Title: title, Format: o.Format, Comment: o.Comment, Columns: len(columns)}
			return
		}
		cur = o
	} else if cur.Type != "" && cur.Type != kind && (!isTabular(cur.Type) || !isTabular(kind)) {
		// Unity Catalog lets a volume and a table share a name; Ostrog governs by name.
		// The object that is registered stays as it is, and the clash is reported.
		res.Conflicts = append(res.Conflicts, name+" ("+kind+")")
		return
	}
	merged, changed := mergeColumns(cur, columns)
	if known && !changed {
		return
	}
	register := rt.Objects.Register
	if kind == uploads.TypeFile {
		register = rt.Objects.RegisterQuietly
	}
	if _, err := register(merged); err != nil {
		res.Invalid++
		return
	}
	if known {
		res.Updated++
	} else {
		res.Registered++
	}
}

func isTabular(kind string) bool { return kind == catalog.TypeTable || kind == catalog.TypeView }

// mergeColumns adds catalog columns that the object does not have yet and fills in
// missing types. Existing columns keep their tags.
func mergeColumns(res model.Resource, cols []catalog.Column) (model.Resource, bool) {
	changed := false
	for _, c := range cols {
		if c.Name == "" {
			continue
		}
		found := false
		for i := range res.Columns {
			if strings.EqualFold(res.Columns[i].Name, c.Name) {
				found = true
				if res.Columns[i].Type == "" && c.Type() != "" {
					res.Columns[i].Type = c.Type()
					changed = true
				}
				if res.Columns[i].Comment == "" && c.Comment != "" {
					res.Columns[i].Comment = c.Comment
					changed = true
				}
			}
		}
		if !found {
			res.Columns = append(res.Columns, model.Column{Name: c.Name, Type: c.Type(), Comment: c.Comment})
			changed = true
		}
	}
	return res, changed
}

// ToolsFor returns the MCP tools enabled for an agent. An agent that is not configured gets none.
func (c *Config) ToolsFor(agent string) []string {
	return append([]string(nil), c.Agents[agent].Tools...)
}
