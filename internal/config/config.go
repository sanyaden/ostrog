// Package config loads ostrog's configuration and its governance-as-code files.
package config

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/connectors"
	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/identity"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/policy"
	"github.com/sanyaden/ostrog/internal/tags"
)

// Config is the main configuration file. Paths are relative to the file.
type Config struct {
	Listen      string `yaml:"listen"`       // API and Trino OPA endpoints
	GuardListen string `yaml:"guard_listen"` // credential guard in front of Unity Catalog
	MCPListen   string `yaml:"mcp_listen"`   // MCP over streamable HTTP
	AuditDB     string `yaml:"audit_db"`

	UnityCatalog struct {
		URL      string `yaml:"url"`
		TokenEnv string `yaml:"token_env"`
	} `yaml:"unity_catalog"`
	Trino struct {
		URL      string            `yaml:"url"`
		Catalogs map[string]string `yaml:"catalogs"`
	} `yaml:"trino"`

	AdminTokenEnv        string `yaml:"admin_token_env"`
	GatewayOnlyClass     string `yaml:"gateway_only_class"`
	AllowPathCredentials bool   `yaml:"allow_path_credentials"`

	Files struct {
		Tags       string `yaml:"tags"`
		Directory  string `yaml:"directory"`
		Grants     string `yaml:"grants"`
		Objects    string `yaml:"objects"`
		Policies   string `yaml:"policies"`
		Connectors string `yaml:"connectors"`
	} `yaml:"files"`

	Agents map[string]struct {
		Tools []string `yaml:"tools"`
	} `yaml:"agents"`

	dir string
}

// DirectoryFile is the static identity snapshot plus service principals.
type DirectoryFile struct {
	identity.Snapshot `yaml:",inline"`
	ServicePrincipals []identity.ServicePrincipal `yaml:"service_principals"`
}

// Load reads the configuration file.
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
	return &c, nil
}

// Path resolves a path relative to the config file.
func (c *Config) Path(p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(c.dir, p)
}

func readYAML(path string, out any) error {
	b, err := os.ReadFile(path)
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
	Config     *Config
	Audit      *audit.Log
	Directory  *identity.Directory
	Grants     *grants.Store
	Objects    *tags.Registry
	Policies   *policy.Store
	Connectors *connectors.Registry
	Authz      *authz.Authorizer
}

// Build loads every governance file and wires the services. Any invalid file stops startup.
func (c *Config) Build(ctx context.Context) (*Runtime, error) {
	log, err := audit.Open(c.Path(c.AuditDB))
	if err != nil {
		return nil, err
	}
	sys := func(action, actor, object, detail string) {
		if actor == "" {
			actor = "ostrog"
		}
		var d []byte
		if detail != "" {
			d, _ = json.Marshal(map[string]string{"detail": detail})
		}
		_ = log.Must(audit.Record{Actor: actor, Action: action, Object: object, Details: d})
	}
	rt := &Runtime{Config: c, Audit: log}

	var tcfg tags.Config
	if c.Files.Tags != "" {
		if err := readYAML(c.Path(c.Files.Tags), &tcfg); err != nil {
			return nil, err
		}
	}
	if rt.Objects, err = tags.NewRegistry(tcfg, func(e tags.Event) { sys(e.Action, e.Actor, e.Object, e.Detail) }); err != nil {
		return nil, err
	}

	rt.Directory = identity.NewDirectory(func(e identity.Event) { sys(e.Action, "", e.Object, e.Detail) })
	if c.Files.Directory != "" {
		if err := rt.SyncDirectory(ctx); err != nil {
			return nil, err
		}
	}

	rt.Grants = grants.NewStore(rt.Directory.CanReceiveGrant, func(e grants.Event) { sys(e.Action, e.Actor, e.Object, e.Detail) })
	if c.Files.Grants != "" {
		var seed grants.Seed
		if err := readYAML(c.Path(c.Files.Grants), &seed); err != nil {
			return nil, err
		}
		if err := rt.Grants.Load(seed); err != nil {
			return nil, fmt.Errorf("grants: %w", err)
		}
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

	rt.Connectors = connectors.NewRegistry(rt.Directory, rt.Objects, func(e connectors.Event) { sys(e.Action, e.Actor, e.Object, e.Detail) })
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

	if c.GatewayOnlyClass != "" {
		if err := rt.Objects.Classes().Check(c.GatewayOnlyClass); err != nil {
			return nil, fmt.Errorf("gateway_only_class: %w", err)
		}
	}
	rt.Authz = &authz.Authorizer{Grants: rt.Grants, Objects: rt.Objects, Policies: rt.Policies, GatewayOnlyClass: c.GatewayOnlyClass}
	return rt, nil
}

// SyncDirectory re-reads the directory file and syncs it. Service principals are registered after users.
func (rt *Runtime) SyncDirectory(ctx context.Context) error {
	var df DirectoryFile
	if err := readYAML(rt.Config.Path(rt.Config.Files.Directory), &df); err != nil {
		return err
	}
	res := rt.Directory.Sync(ctx, identity.StaticProvider{Snap: df.Snapshot})
	if res.Failed {
		return fmt.Errorf("directory sync: %s", res.Error)
	}
	for _, sp := range df.ServicePrincipals {
		if err := rt.Directory.RegisterServicePrincipal(sp); err != nil {
			return fmt.Errorf("service principal %s: %w", sp.ID, err)
		}
	}
	return nil
}

// ReloadPolicies re-reads the policy file. An invalid file leaves the active set in force.
func (rt *Runtime) ReloadPolicies() (*policy.Set, error) {
	src, err := os.ReadFile(rt.Config.Path(rt.Config.Files.Policies))
	if err != nil {
		return nil, err
	}
	set, err := rt.Policies.Apply(src)
	if err != nil {
		d, _ := json.Marshal(map[string]string{"error": err.Error()})
		_ = rt.Audit.Must(audit.Record{Actor: "ostrog", Action: "policy.apply", Decision: "deny", Details: d})
		return nil, fmt.Errorf("policies: %w", err)
	}
	_ = rt.Audit.Must(audit.Record{Actor: "ostrog", Action: "policy.apply", Decision: "allow", Object: set.Version()})
	return set, nil
}

// ToolsFor returns the MCP tools enabled for an agent.
func (c *Config) ToolsFor(agent string) []string { return c.Agents[agent].Tools }
