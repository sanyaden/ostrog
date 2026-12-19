package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/catalog"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/shared"
)

// Guard is a reverse proxy in front of Unity Catalog. Engines talk to the guard
// instead of the catalog. It passes requests through, except that it refuses every
// request that would hand out storage credentials for an object that must be read
// only through the gateway.
//
// The guard does not know who is calling: Unity Catalog checks the caller's token and
// its own grants. That is why an object is gateway-only as soon as any policy applies
// to it for anybody (see authz.Authorizer.GatewayOnly).
//
// What it refuses for gateway-only objects:
//   - temporary table, volume and model-version credentials;
//   - temporary path credentials, always, unless explicitly allowed;
//   - every Iceberg REST request for the table. Unity Catalog returns storage
//     credentials when a table is loaded, whether or not the client asked for them,
//     and has a credentials endpoint of its own, so the whole table is closed;
//   - renaming the table, which would move its data out from under its policies.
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

	// Shared, when set, makes the ids this guard has seen known to the other processes,
	// so a client may look an object up through one and ask for credentials through another.
	Shared *shared.Store

	proxy *httputil.ReverseProxy
	mu    sync.RWMutex
	ids   map[string]seenID // table_id / volume_id -> full name
}

// seenID is an object's full name and when this process last told the others about it.
type seenID struct {
	name string
	told time.Time
}

// kindGuardID is the kind of the shared entries that map an id to a full name. They
// live for idsFor and are written again when half of that has passed.
const (
	kindGuardID = "guard_id"
	idsFor      = 24 * time.Hour
)

// nameOf returns the full name behind an id: from this process's map, or from what
// another process has seen. An id nobody has seen has no name, and is refused.
func (g *Guard) nameOf(ctx context.Context, id string) string {
	g.mu.RLock()
	name := g.ids[id].name
	g.mu.RUnlock()
	if name != "" || g.Shared == nil || id == "" {
		return name
	}
	name, ok, err := g.Shared.Get(ctx, kindGuardID, id)
	if err != nil || !ok || !model.ValidName(name, 3, 3) {
		return ""
	}
	g.mu.Lock()
	if len(g.ids) >= maxIDs {
		g.ids = map[string]seenID{}
	}
	g.ids[id] = seenID{name: name, told: time.Now()}
	g.mu.Unlock()
	return name
}

// maxIDs bounds the id map. When it is full it is emptied; clients then look
// their objects up again, which is safe.
const maxIDs = 200000

// NewGuard returns a guard proxying to the catalog at upstream.
func NewGuard(upstream *url.URL, a *authz.Authorizer, log *audit.Log) *Guard {
	g := &Guard{Authz: a, Audit: log, ids: map[string]seenID{}}
	g.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstream)
			// Let the transport negotiate compression itself, so that responses
			// reach ModifyResponse decoded and ids can be learned from them.
			pr.Out.Header.Del("Accept-Encoding")
		},
		ModifyResponse: g.learn,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			slog.Error("unity catalog is unreachable", "err", err)
			writeGuardError(w, http.StatusBadGateway, "UNAVAILABLE", "ostrog: unity catalog is unreachable")
		},
	}
	return g
}

var (
	icebergTable  = regexp.MustCompile(`^/iceberg/v1/catalogs/([^/]+)/namespaces/([^/]+)/tables/([^/]+)(?:/.*)?$`)
	icebergRename = regexp.MustCompile(`^/iceberg/v1/catalogs/([^/]+)/tables/rename$`)
)

// suspicious reports whether a request path could be read differently by the catalog
// than by the guard. Such requests are refused instead of guessed at.
func suspicious(escaped string) bool {
	lower := strings.ToLower(escaped)
	for _, bad := range []string{"%2f", "%5c", "%2e", "%00", "%3b", "\\", ";", "//", "/./", "/../"} {
		if strings.Contains(lower, bad) {
			return true
		}
	}
	return strings.HasSuffix(lower, "/.") || strings.HasSuffix(lower, "/..")
}

func (g *Guard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if suspicious(r.URL.EscapedPath()) {
		g.refuse(w, r, "", "request path is not in canonical form")
		return
	}
	p := strings.TrimRight(r.URL.Path, "/")
	rel, underAPI := strings.CutPrefix(p, catalog.APIPrefix)
	lower := strings.ToLower(rel)
	switch {
	case !underAPI:
		// Not the catalog API (for example the control API): nothing to guard.
	case rel == "/temporary-table-credentials":
		g.byID(w, r, "table_id")
		return
	case rel == "/temporary-volume-credentials":
		g.byID(w, r, "volume_id")
		return
	case rel == "/temporary-model-version-credentials":
		g.model(w, r)
		return
	case rel == "/temporary-path-credentials":
		if !g.AllowPathCredentials {
			g.refuse(w, r, "path", "path credentials are disabled; read through the gateway")
			return
		}
	case strings.HasPrefix(lower, "/temporary") && strings.Contains(lower, "credential"):
		// A credential endpoint this guard does not know. Refuse it rather than pass it on.
		g.refuse(w, r, rel, "unknown credential endpoint")
		return
	case icebergRename.MatchString(rel):
		g.rename(w, r, icebergRename.FindStringSubmatch(rel)[1])
		return
	default:
		if m := icebergTable.FindStringSubmatch(rel); m != nil {
			name := m[1] + "." + m[2] + "." + m[3]
			if ok, why := g.Authz.MayVendCredentials(name); !ok {
				g.refuse(w, r, name, why)
				return
			}
		}
	}
	g.forward(w, r, rel)
}

// forward records the call and passes it to the catalog. Without an audit record
// nothing is forwarded.
func (g *Guard) forward(w http.ResponseWriter, r *http.Request, object string) {
	if !g.record(r, "catalog."+r.Method, object, "forward", "") {
		writeGuardError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "ostrog: audit log is unavailable")
		return
	}
	g.proxy.ServeHTTP(w, r)
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeGuardError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "ostrog: request body is missing or too large")
		return nil, false
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	return body, true
}

func (g *Guard) byID(w http.ResponseWriter, r *http.Request, key string) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var req map[string]any
	_ = json.Unmarshal(body, &req)
	id, _ := req[key].(string)
	name := g.nameOf(r.Context(), id)
	if name == "" {
		g.refuse(w, r, key, "unknown "+key+"; look the object up through this endpoint first")
		return
	}
	if ok, why := g.Authz.MayVendCredentials(name); !ok {
		g.refuse(w, r, name, why)
		return
	}
	g.forward(w, r, name)
}

func (g *Guard) model(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r)
	if !ok {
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
	g.forward(w, r, name)
}

func (g *Guard) rename(w http.ResponseWriter, r *http.Request, cat string) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var req struct {
		Source struct {
			Namespace []string `json:"namespace"`
			Name      string   `json:"name"`
		} `json:"source"`
	}
	_ = json.Unmarshal(body, &req)
	name := cat + "." + strings.Join(req.Source.Namespace, ".") + "." + req.Source.Name
	if ok, why := g.Authz.MayVendCredentials(name); !ok {
		g.refuse(w, r, name, "renaming is refused: "+why)
		return
	}
	g.forward(w, r, name)
}

func writeGuardError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error_code": code, "message": msg})
}

func (g *Guard) refuse(w http.ResponseWriter, r *http.Request, object, why string) {
	g.record(r, "guard.refuse", object, "deny", why)
	msg := "ostrog: refused"
	if object != "" {
		msg += " for " + object
	}
	writeGuardError(w, http.StatusForbidden, "PERMISSION_DENIED", msg+": "+why)
}

func (g *Guard) record(r *http.Request, action, object, decision, why string) bool {
	if g.Audit == nil {
		return true
	}
	if len(object) > 512 {
		object = object[:512]
	}
	path := r.URL.Path
	if len(path) > 512 {
		path = path[:512]
	}
	details := map[string]string{"method": r.Method, "path": path}
	if why != "" {
		details["reason"] = why
	}
	d, _ := json.Marshal(details)
	if err := g.Audit.Write(r.Context(), audit.Record{Actor: callerHint(r), Action: action, Object: object, Decision: decision, Details: d}); err != nil {
		slog.Error("audit write failed", "action", action, "err", err)
		return false
	}
	return true
}

// callerHint names the caller in audit records. The guard does not validate catalog tokens;
// Unity Catalog does that. The hint is a fingerprint of the token, never any part of it.
func callerHint(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return "anonymous"
	}
	sum := sha256.Sum256([]byte(auth))
	return "token-sha256:" + hex.EncodeToString(sum[:8])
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
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Del("Content-Length")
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
	name, now := c+"."+s+"."+n, time.Now()
	var tell []string
	g.mu.Lock()
	for _, k := range []string{"table_id", "volume_id"} {
		if id, _ := m[k].(string); id != "" {
			if len(g.ids) >= maxIDs {
				g.ids = map[string]seenID{}
			}
			was := g.ids[id]
			if g.Shared != nil && (was.name != name || now.Sub(was.told) >= idsFor/2) {
				tell = append(tell, id)
				was.told = now
			}
			g.ids[id] = seenID{name: name, told: was.told}
		}
	}
	g.mu.Unlock()
	for _, id := range tell {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if err := g.Shared.Put(ctx, kindGuardID, id, name, now.Add(idsFor)); err != nil {
			// The other processes will refuse this id until a client looks the object up
			// through them: closed, not open.
			slog.Warn("the guard could not share an object id", "err", err)
		}
		cancel()
	}
}
