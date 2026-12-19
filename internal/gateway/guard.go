package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/catalog"
)

// Guard is a reverse proxy in front of Unity Catalog. Engines talk to the guard
// instead of the catalog. It passes everything through, except that it refuses
// storage credentials for objects that must be read only through the gateway.
//
// Table and volume credential requests carry an id, not a name. The guard learns
// id-to-name mappings from catalog responses that pass through it; an id it has
// not seen is refused, so the guard fails closed.
type Guard struct {
	Authz *authz.Authorizer
	Audit *audit.Log
	// AllowPathCredentials permits temporary-path-credentials. Off by default,
	// because a path can point into protected storage.
	AllowPathCredentials bool

	proxy *httputil.ReverseProxy
	mu    sync.RWMutex
	ids   map[string]string // table_id / volume_id -> full name
}

// NewGuard returns a guard proxying to the catalog at upstream.
func NewGuard(upstream *url.URL, a *authz.Authorizer, log *audit.Log) *Guard {
	g := &Guard{Authz: a, Audit: log, ids: map[string]string{}}
	g.proxy = httputil.NewSingleHostReverseProxy(upstream)
	g.proxy.ModifyResponse = g.learn
	return g
}

var icebergTable = regexp.MustCompile(`/iceberg/v1/(?:catalogs/)?([^/]+)/namespaces/([^/]+)/tables/([^/]+)$`)

func (g *Guard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(r.URL.Path, catalog.APIPrefix)
	switch {
	case r.Method == http.MethodPost && p == "/temporary-table-credentials":
		g.byID(w, r, "table_id")
		return
	case r.Method == http.MethodPost && p == "/temporary-volume-credentials":
		g.byID(w, r, "volume_id")
		return
	case r.Method == http.MethodPost && p == "/temporary-model-version-credentials":
		g.model(w, r)
		return
	case r.Method == http.MethodPost && p == "/temporary-path-credentials" && !g.AllowPathCredentials:
		g.refuse(w, r, "path", "path credentials are disabled; read through the gateway")
		return
	}
	if m := icebergTable.FindStringSubmatch(p); m != nil && r.Method == http.MethodGet &&
		strings.Contains(strings.ToLower(r.Header.Get("X-Iceberg-Access-Delegation")), "vended-credentials") {
		ns, _ := url.PathUnescape(m[2])
		ns = strings.ReplaceAll(ns, "\x1f", ".")
		name := m[1] + "." + ns + "." + m[3]
		if ok, why := g.Authz.MayVendCredentials(name); !ok {
			g.refuse(w, r, name, why)
			return
		}
	}
	g.proxy.ServeHTTP(w, r)
}

func (g *Guard) byID(w http.ResponseWriter, r *http.Request, key string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var req map[string]any
	_ = json.Unmarshal(body, &req)
	id, _ := req[key].(string)
	g.mu.RLock()
	name := g.ids[id]
	g.mu.RUnlock()
	if name == "" {
		g.refuse(w, r, key+":"+id, "unknown "+key+"; look the object up through this endpoint first")
		return
	}
	if ok, why := g.Authz.MayVendCredentials(name); !ok {
		g.refuse(w, r, name, why)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	g.proxy.ServeHTTP(w, r)
}

func (g *Guard) model(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var req struct {
		Catalog string `json:"catalog_name"`
		Schema  string `json:"schema_name"`
		Model   string `json:"model_name"`
	}
	_ = json.Unmarshal(body, &req)
	name := req.Catalog + "." + req.Schema + "." + req.Model
	if ok, why := g.Authz.MayVendCredentials(name); !ok {
		g.refuse(w, r, name, why)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	g.proxy.ServeHTTP(w, r)
}

func (g *Guard) refuse(w http.ResponseWriter, r *http.Request, object, why string) {
	if g.Audit != nil {
		d, _ := json.Marshal(map[string]string{"reason": why, "path": r.URL.Path})
		_, _ = g.Audit.Append(r.Context(), audit.Record{Actor: callerHint(r), Action: "guard.credentials", Object: object, Decision: "deny", Details: d})
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error_code": "PERMISSION_DENIED",
		"message":    "ostrog: storage credentials refused for " + object + ": " + why,
	})
}

// callerHint names the caller in audit records. The guard does not validate catalog tokens;
// Unity Catalog does that. The hint is a fingerprint, never the token itself.
func callerHint(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return "anonymous@" + r.RemoteAddr
	}
	if len(auth) > 12 {
		auth = auth[len(auth)-6:]
	}
	return "token…" + auth
}

// learn records id-to-name mappings from catalog responses.
func (g *Guard) learn(resp *http.Response) error {
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "json") {
		return nil
	}
	p := strings.TrimPrefix(resp.Request.URL.Path, catalog.APIPrefix)
	if !strings.HasPrefix(p, "/tables") && !strings.HasPrefix(p, "/volumes") {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	resp.Body.Close()
	if err != nil {
		return err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	var one map[string]any
	if json.Unmarshal(body, &one) == nil {
		g.remember(one)
		for _, k := range []string{"tables", "volumes"} {
			if list, ok := one[k].([]any); ok {
				for _, x := range list {
					if m, ok := x.(map[string]any); ok {
						g.remember(m)
					}
				}
			}
		}
	}
	return nil
}

func (g *Guard) remember(m map[string]any) {
	c, _ := m["catalog_name"].(string)
	s, _ := m["schema_name"].(string)
	n, _ := m["name"].(string)
	if c == "" || s == "" || n == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, k := range []string{"table_id", "volume_id"} {
		if id, _ := m[k].(string); id != "" {
			g.ids[id] = c + "." + s + "." + n
		}
	}
}
