// Package api is ostrog's HTTP API: health, decisions, audit, reviews, tokens and reloads,
// plus the Trino OPA endpoints.
package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/config"
	"github.com/sanyaden/ostrog/internal/gateway"
	"github.com/sanyaden/ostrog/internal/policy"
)

// Server serves the API.
type Server struct {
	RT         *config.Runtime
	AdminToken string // empty disables admin endpoints
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "policies": s.RT.Policies.Current().Version()})
	})
	(&gateway.Trino{Authz: s.RT.Authz, Resolve: s.RT.Directory.Principal, Audit: s.RT.Audit, Catalogs: s.RT.Config.Trino.Catalogs}).Register(mux)

	mux.HandleFunc("POST /v1/decisions", s.admin(s.decision))
	mux.HandleFunc("GET /v1/credentials/check", s.admin(s.credentials))
	mux.HandleFunc("POST /v1/policies/validate", s.admin(s.validatePolicies))
	mux.HandleFunc("POST /v1/policies/reload", s.admin(s.reloadPolicies))
	mux.HandleFunc("POST /v1/identity/sync", s.admin(s.sync))
	mux.HandleFunc("POST /v1/tokens", s.admin(s.issueToken))

	mux.HandleFunc("GET /v1/audit", s.security(s.queryAudit))
	mux.HandleFunc("GET /v1/audit/verify", s.security(s.verifyAudit))
	for _, m := range []string{"PUT", "PATCH", "DELETE", "POST"} {
		mux.HandleFunc(m+" /v1/audit", s.auditChangeAttempt)
		mux.HandleFunc(m+" /v1/audit/{seq}", s.auditChangeAttempt)
	}
	mux.HandleFunc("GET /v1/reviews", s.security(s.listReviews))
	mux.HandleFunc("POST /v1/reviews/{id}/approve", s.security(s.approveReview))
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	return ""
}

func (s *Server) isAdmin(r *http.Request) bool {
	tok := bearer(r)
	return s.AdminToken != "" && tok != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.AdminToken)) == 1
}

func (s *Server) admin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAdmin(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "admin token required"})
			return
		}
		h(w, r)
	}
}

type ctxKey struct{}

// security allows the admin token or a token of a member of the security group.
func (s *Server) security(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.isAdmin(r) {
			h(w, r)
			return
		}
		p, err := s.RT.Directory.Authenticate(bearer(r))
		if err != nil || !p.InGroup(s.RT.Objects.SecurityGroup()) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "security role required"})
			return
		}
		h(w, r.WithContext(withPrincipal(r, p)))
	}
}

func (s *Server) decision(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Principal  string   `json:"principal"`
		OnBehalfOf string   `json:"on_behalf_of"`
		Object     string   `json:"object"`
		Columns    []string `json:"columns"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	p, err := s.RT.Directory.Principal(req.Principal)
	if err != nil {
		writeJSON(w, http.StatusOK, policy.Decision{Reason: err.Error()})
		return
	}
	if req.OnBehalfOf != "" {
		u, err := s.RT.Directory.Principal(req.OnBehalfOf)
		if err != nil {
			writeJSON(w, http.StatusOK, policy.Decision{Reason: err.Error()})
			return
		}
		p.OnBehalfOf = &u
	}
	_, d := s.RT.Authz.Read(p, req.Object, req.Columns)
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) credentials(w http.ResponseWriter, r *http.Request) {
	ok, why := s.RT.Authz.MayVendCredentials(r.URL.Query().Get("object"))
	writeJSON(w, http.StatusOK, map[string]any{"allowed": ok, "reason": why})
}

func (s *Server) validatePolicies(w http.ResponseWriter, r *http.Request) {
	src, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	set, err := policy.Parse(src, s.RT.Objects.Classes())
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"valid": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": true, "version": set.Version()})
}

func (s *Server) reloadPolicies(w http.ResponseWriter, r *http.Request) {
	set, err := s.RT.ReloadPolicies()
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"applied": false, "error": err.Error(), "active": s.RT.Policies.Current().Version()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"applied": true, "version": set.Version()})
}

func (s *Server) sync(w http.ResponseWriter, r *http.Request) {
	if err := s.RT.SyncDirectory(r.Context()); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	runs := s.RT.Directory.Runs()
	writeJSON(w, http.StatusOK, runs[len(runs)-1])
}

func (s *Server) issueToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Principal string `json:"principal"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	tok, err := s.RT.Directory.IssueToken(req.Principal)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	_ = s.RT.Audit.Must(audit.Record{Actor: "admin", Action: "token.issue", Object: req.Principal})
	writeJSON(w, http.StatusCreated, map[string]string{"token": tok})
}

func parseTime(v string) (time.Time, error) {
	if v == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339, v)
}

func (s *Server) queryAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, err1 := parseTime(q.Get("from"))
	to, err2 := parseTime(q.Get("to"))
	if err := errors.Join(err1, err2); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "from and to must be RFC 3339 times"})
		return
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 10000 {
		limit = 1000
	}
	recs, err := s.RT.Audit.Query(r.Context(), audit.Filter{Actor: q.Get("actor"), OnBehalfOf: q.Get("on_behalf_of"), Object: q.Get("object"),
		Action: q.Get("action"), Decision: q.Get("decision"), From: from, To: to, Limit: limit})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"records": recs})
}

func (s *Server) verifyAudit(w http.ResponseWriter, r *http.Request) {
	seq, err := s.RT.Audit.Verify(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"intact": seq == 0, "first_broken_seq": seq})
}

func (s *Server) auditChangeAttempt(w http.ResponseWriter, r *http.Request) {
	actor := "anonymous"
	if p, err := s.RT.Directory.Authenticate(bearer(r)); err == nil {
		actor = p.ID
	} else if s.isAdmin(r) {
		actor = "admin"
	}
	d, _ := json.Marshal(map[string]string{"method": r.Method, "path": r.URL.Path, "remote": r.RemoteAddr})
	_ = s.RT.Audit.Must(audit.Record{Actor: actor, Action: "audit.modify_attempt", Decision: "deny", Details: d})
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "the audit log is append-only"})
}

func (s *Server) listReviews(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"reviews": s.RT.Objects.Reviews()})
}

func (s *Server) approveReview(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad review id"})
		return
	}
	p, ok := principalFrom(r)
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "approve with a security user's token, not the admin token"})
		return
	}
	if err := s.RT.Objects.Approve(p, id); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approved": id})
}
