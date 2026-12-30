// Package api is ostrog's HTTP API: health, decisions, audit, reviews, tokens and reloads,
// plus the Trino OPA endpoints.
package api

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/brain"
	"github.com/sanyaden/ostrog/internal/changereq"
	"github.com/sanyaden/ostrog/internal/changerules"
	"github.com/sanyaden/ostrog/internal/config"
	"github.com/sanyaden/ostrog/internal/descio"
	"github.com/sanyaden/ostrog/internal/gateway"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/policy"
	"github.com/sanyaden/ostrog/internal/tags"
	"github.com/sanyaden/ostrog/internal/uploads"
	"github.com/sanyaden/ostrog/internal/versions"
	"github.com/sanyaden/ostrog/internal/websession"
	"github.com/sanyaden/ostrog/internal/webui"
)

// Server serves the API.
//
// Three kinds of caller exist. The admin token operates the service: reloads, syncs,
// issuing tokens. It cannot read the audit log. Members of the security group, with
// their own user token, read the audit log and approve reviews. Any user, with their
// own token, may ask to change the class of an object they hold MODIFY on.
type Server struct {
	RT         *config.Runtime
	AdminToken string // empty disables admin endpoints
	OPAPathKey string // see gateway.Trino.PathKey
	// MetricsToken, when set, is the bearer token GET /metrics requires. Without it the
	// endpoint is open, like the health checks: it carries counts, never names.
	MetricsToken string
}

type ctxKey struct{}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /readyz", s.ready)
	mux.HandleFunc("GET /metrics", s.metrics)
	(&gateway.Trino{
		Authz: s.RT.Authz, Users: s.RT.Directory.User, Agents: s.RT.Directory.Agent, Audit: s.RT.Audit,
		Catalogs: s.RT.Config.Trino.Catalogs, PathKey: s.OPAPathKey, ServiceUsers: serviceUsers(s.RT.Config),
	}).Register(mux)

	mux.HandleFunc("POST /v1/decisions", s.admin(s.decision))
	mux.HandleFunc("GET /v1/credentials/check", s.admin(s.credentials))
	mux.HandleFunc("POST /v1/policies/validate", s.operator(s.validatePolicies))
	mux.HandleFunc("POST /v1/policies/reload", s.operator(s.reloadPolicies))
	mux.HandleFunc("POST /v1/change-rules/reload", s.operator(s.reloadChangeRules))
	mux.HandleFunc("POST /v1/identity/sync", s.operator(s.sync))
	mux.HandleFunc("POST /v1/catalog/discover", s.operator(s.discover))
	mux.HandleFunc("GET /v1/settings/uploads", s.operator(s.uploadSettings))
	mux.HandleFunc("PUT /v1/settings/uploads", s.operator(s.setUploadSettings))
	mux.HandleFunc("DELETE /v1/settings/uploads", s.operator(s.resetUploadSettings))
	mux.HandleFunc("GET /v1/policies", s.user(s.policiesInForce))
	mux.HandleFunc("POST /v1/tokens", s.admin(s.issueToken))

	mux.HandleFunc("GET /v1/audit", s.security(s.queryAudit))
	mux.HandleFunc("GET /v1/audit/verify", s.security(s.verifyAudit))
	for _, m := range []string{"PUT", "PATCH", "DELETE", "POST"} {
		mux.HandleFunc(m+" /v1/audit", s.auditChangeAttempt)
		mux.HandleFunc(m+" /v1/audit/{seq}", s.auditChangeAttempt)
	}
	mux.HandleFunc("GET /v1/reviews", s.security(s.listReviews))
	mux.HandleFunc("POST /v1/explain", s.user(s.explain))
	mux.HandleFunc("POST /v1/objects/class", s.user(s.setClass))
	mux.HandleFunc("GET /v1/home", s.user(s.home))
	mux.HandleFunc("GET /v1/catalog/search", s.user(s.searchCatalog))
	mux.HandleFunc("GET /v1/catalog/objects/{name}", s.user(s.object))
	mux.HandleFunc("GET /v1/catalog/objects/{name}/versions", s.user(s.objectVersions))
	mux.HandleFunc("GET /v1/catalog/objects/{name}/versions/compare", s.user(s.compareVersions))
	// Versions are only ever added by an accepted change. Nothing changes or removes one.
	for _, m := range []string{"PUT", "PATCH", "DELETE", "POST"} {
		mux.HandleFunc(m+" /v1/catalog/objects/{name}/versions", s.versionChangeAttempt)
		mux.HandleFunc(m+" /v1/catalog/objects/{name}/versions/{rest...}", s.versionChangeAttempt)
	}
	mux.HandleFunc("POST /v1/objects/edit", s.user(s.editObject))
	mux.HandleFunc("GET /v1/catalog/objects/{name}/requests", s.user(s.listRequests))
	mux.HandleFunc("GET /v1/catalog/schemas/{schema}/descriptions", s.user(s.exportDescriptions))
	mux.HandleFunc("POST /v1/descriptions/import", s.user(s.importDescriptions))
	mux.HandleFunc("GET /v1/uploads/config", s.user(s.uploadsConfig))
	mux.HandleFunc("POST /v1/uploads", s.user(s.upload))
	mux.HandleFunc("GET /v1/files", s.user(s.listFiles))
	mux.HandleFunc("GET /v1/files/{name}", s.user(s.download))
	mux.HandleFunc("GET /v1/files/{name}/preview", s.user(s.previewFile))
	mux.HandleFunc("GET /v1/files/{name}/view", s.user(s.viewFile))
	mux.HandleFunc("PATCH /v1/files/{name}", s.user(s.moveFile))
	mux.HandleFunc("GET /v1/files/{name}/contents", s.user(s.fileContents))
	mux.HandleFunc("PUT /v1/files/{name}/contents", s.user(s.replaceFile))
	mux.HandleFunc("GET /v1/files/deleted", s.user(s.deletedFiles))
	mux.HandleFunc("DELETE /v1/files/{name}", s.user(s.deleteFile))
	mux.HandleFunc("POST /v1/files/{name}/restore", s.user(s.restoreFile))
	mux.HandleFunc("GET /v1/schemas", s.user(s.listSchemas))
	mux.HandleFunc("POST /v1/schemas", s.user(s.createSchema))
	mux.HandleFunc("GET /v1/schemas/{name}", s.user(s.schema))
	mux.HandleFunc("PATCH /v1/schemas/{name}", s.user(s.changeSchema))
	mux.HandleFunc("GET /v1/unsorted", s.user(s.unsorted))
	mux.HandleFunc("GET /v1/access", s.user(s.listAccess))
	mux.HandleFunc("GET /v1/access/{name}", s.user(s.access))
	mux.HandleFunc("POST /v1/access/{name}/{op}", s.user(s.changeAccess))
	mux.HandleFunc("GET /v1/principals", s.user(s.principals))
	mux.HandleFunc("GET /v1/principals/{ref}/access", s.user(s.principalAccess))
	mux.HandleFunc("POST /v1/requests", s.user(s.fileRequest))
	mux.HandleFunc("POST /v1/requests/{id}/{decision}", s.user(s.decideRequest))

	// Sign-in to the web interface, when it is configured. Without it the routes do not
	// exist, and the interface offers no sign-in.
	mux.HandleFunc("GET /v1/session", s.session)
	if m := s.RT.Sessions; m != nil {
		mux.HandleFunc("GET "+websession.LoginPath, m.Login)
		mux.HandleFunc("GET "+websession.CallbackPath, m.Callback)
		mux.HandleFunc("POST "+websession.LogoutPath, m.Logout)
	} else {
		mux.Handle("/ui/auth/", http.NotFoundHandler())
	}

	// The web interface: static files only. It gets no token and no rights of its own.
	mux.Handle(webui.Prefix, webui.Handler())
	mux.Handle("GET /ui", http.RedirectHandler(webui.Prefix, http.StatusPermanentRedirect))
	mux.Handle("GET /{$}", http.RedirectHandler(webui.Prefix, http.StatusFound))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func serviceUsers(c *config.Config) []string {
	if c.Trino.ServiceUser == "" {
		return nil
	}
	return []string{c.Trino.ServiceUser}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func readJSON(w http.ResponseWriter, r *http.Request, limit int64, out any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		fail(w, http.StatusBadRequest, "request body must be a JSON object with the documented fields")
		return false
	}
	return true
}

func bearer(r *http.Request) string {
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, prefix) {
		return strings.TrimPrefix(h, prefix)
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
			w.Header().Set("WWW-Authenticate", `Bearer realm="ostrog"`)
			fail(w, http.StatusUnauthorized, "admin token required")
			return
		}
		h(w, r)
	}
}

// isOperator reports whether p is a person in the configured operators group.
func (s *Server) isOperator(p model.Principal) bool {
	g := s.RT.Config.OperatorsGroup
	return g != "" && p.Kind == model.KindUser && p.OnBehalfOf == nil && p.InGroup(g)
}

// operator requires the admin token, or a person in the operators group under their own
// token or session. Anyone else who is signed in is refused, and the refusal is on record.
func (s *Server) operator(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.isAdmin(r) {
			h(w, r)
			return
		}
		p, err := s.caller(r)
		if err != nil || p.Kind != model.KindUser {
			w.Header().Set("WWW-Authenticate", `Bearer realm="ostrog"`)
			fail(w, http.StatusUnauthorized, "the admin token or an operator's sign-in is required")
			return
		}
		if !s.isOperator(p) {
			rec := audit.Record{Actor: p.Ref(), Action: "operator.refused", Decision: "deny", Details: details(map[string]string{"method": r.Method, "path": clip(r.URL.Path, 200)})}
			if err := s.RT.Audit.Write(r.Context(), rec); err != nil {
				slog.Error("audit write failed", "action", rec.Action, "err", err)
			}
			fail(w, http.StatusForbidden, "operators role required")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
	}
}

// operatorName names who runs an operator action: the person, or the admin token.
func operatorName(r *http.Request) string {
	if p := principalFrom(r); p.ID != "" {
		return p.Ref()
	}
	return "admin"
}

// policiesInForce lists the policy set in force, read-only, for operators and security.
func (s *Server) policiesInForce(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	if !s.isOperator(p) && !p.InGroup(s.RT.Objects.SecurityGroup()) {
		fail(w, http.StatusForbidden, "operators or security role required")
		return
	}
	set := s.RT.Policies.Current()
	out := map[string]any{"version": set.Version(), "policies": set.Policies()}
	if s.RT.ChangeRules != nil {
		out["change_rules"] = s.RT.ChangeRules.Current().Version()
	}
	writeJSON(w, http.StatusOK, out)
}

// searchCatalog lists the objects the caller holds BROWSE on, with the counts of every
// filter. It returns metadata only, never data values.
func (s *Server) searchCatalog(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	q := brain.CatalogQuery{Q: v.Get("q"), Types: v["type"], Classes: v["class"], Tags: v["tag"], Owners: v["owner"], Schemas: v["schema"], Formats: v["format"]}
	if len(q.Q) > brain.MaxQueryBytes {
		fail(w, http.StatusBadRequest, "the search text is too long")
		return
	}
	for _, list := range [][]string{q.Types, q.Classes, q.Tags, q.Owners, q.Schemas, q.Formats} {
		if len(list) > brain.MaxFilterValues {
			fail(w, http.StatusBadRequest, "too many values in one filter")
			return
		}
	}
	for name, dst := range map[string]*int{"offset": &q.Offset, "limit": &q.Limit} {
		if raw := v.Get(name); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 0 || n > 1_000_000 {
				fail(w, http.StatusBadRequest, name+" must be a non-negative number")
				return
			}
			*dst = n
		}
	}
	svc := &brain.Service{Authz: s.RT.Authz, Audit: s.RT.Audit}
	page, err := svc.Catalog(r.Context(), brain.Caller{Principal: principalFrom(r)}, q)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, page)
}

// object returns one object's page: its metadata and the actions the caller is allowed.
// An object the caller may not browse answers like one that does not exist.
func (s *Server) object(w http.ResponseWriter, r *http.Request) {
	svc := &brain.Service{Authz: s.RT.Authz, Audit: s.RT.Audit, Rules: s.RT.ChangeRules}
	page, err := svc.Object(r.Context(), brain.Caller{Principal: principalFrom(r)}, r.PathValue("name"))
	switch {
	case errors.Is(err, brain.ErrNotFound):
		fail(w, http.StatusNotFound, "there is no such object, or you may not see it")
	case err != nil:
		fail(w, http.StatusServiceUnavailable, err.Error())
	case page.Type == uploads.TypeFile && s.RT.Uploads != nil:
		// An uploaded file: its stored facts, and whether this person may have its bytes.
		out := struct {
			brain.ObjectPage
			File *uploads.File `json:"file,omitempty"`
		}{ObjectPage: page}
		if f, err := s.RT.Uploads.Get(r.Context(), principalFrom(r), page.Name); err == nil {
			out.File = &f
			out.Actions = append(out.Actions, brain.Action{Name: "download", Allowed: s.RT.Uploads.MayRead(principalFrom(r), page.Name), Reason: "not_readable"})
			if out.Actions[len(out.Actions)-1].Allowed {
				out.Actions[len(out.Actions)-1].Reason = ""
			}
			del := brain.Action{Name: "delete", Allowed: s.RT.Uploads.MayDelete(r.Context(), principalFrom(r), page.Name)}
			if !del.Allowed {
				del.Reason = "not_owner"
			} else if s.RT.Requests != nil {
				// A file of the two highest classes is deleted after approval by security.
				del.Outcome = changerules.Apply
				if s.RT.Requests.DeleteWaits(r.Context(), principalFrom(r), page.Name) {
					del.Outcome, del.Approver = changerules.Wait, changerules.ApproverSecurity
				}
			}
			out.Actions = append(out.Actions, del)
		}
		writeJSON(w, http.StatusOK, out)
	default:
		writeJSON(w, http.StatusOK, page)
	}
}

// uploadsConfig says whether uploads are on, and their limits.
func (s *Server) uploadsConfig(w http.ResponseWriter, r *http.Request) {
	if s.RT.Uploads == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	maxBytes, ext := s.RT.Uploads.Limits()
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "max_bytes": maxBytes, "extensions": ext, "classes": s.RT.Objects.Classes(),
		"schemas": s.RT.Uploads.Schemas(principalFrom(r), s.RT.Objects.Schemas())})
}

// listFiles lists the uploaded files the caller may see.
func (s *Server) listFiles(w http.ResponseWriter, r *http.Request) {
	if s.RT.Uploads == nil {
		writeJSON(w, http.StatusOK, map[string]any{"files": []uploads.Listed{}})
		return
	}
	files, err := s.RT.Uploads.List(r.Context(), principalFrom(r))
	if err != nil {
		slog.Error("listing files failed", "err", err)
		fail(w, http.StatusServiceUnavailable, "the files could not be listed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": files})
}

// previewFile shows the beginning of a file to a person who may read it, as data in JSON:
// the browser never gets the file itself to show.
func (s *Server) previewFile(w http.ResponseWriter, r *http.Request) {
	if s.RT.Uploads == nil {
		fail(w, http.StatusNotFound, uploads.ErrNotFound.Error())
		return
	}
	v, err := s.RT.Uploads.Preview(r.Context(), principalFrom(r), r.PathValue("name"))
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, v)
	case errors.Is(err, uploads.ErrNotFound):
		fail(w, http.StatusNotFound, err.Error())
	case errors.Is(err, uploads.ErrDenied):
		fail(w, http.StatusForbidden, err.Error())
	default:
		slog.Error("preview failed", "err", err)
		fail(w, http.StatusServiceUnavailable, "the file is unavailable")
	}
}

// upload takes a file as the request body and registers it in a schema. What it is
// comes in the query: schema, file (the file's name), and optionally name, class and
// description.
func (s *Server) upload(w http.ResponseWriter, r *http.Request) {
	if s.RT.Uploads == nil {
		fail(w, http.StatusNotFound, "uploads are not configured")
		return
	}
	q := r.URL.Query()
	maxBytes, _ := s.RT.Uploads.Limits()
	f, err := s.RT.Uploads.Upload(r.Context(), principalFrom(r), uploads.Request{Schema: q.Get("schema"), Name: q.Get("name"), Class: q.Get("class"),
		FileName: q.Get("file"), Description: q.Get("description"), Folder: q.Get("folder")}, http.MaxBytesReader(w, r.Body, maxBytes+1))
	var tooLarge *http.MaxBytesError
	switch {
	case err == nil:
		writeJSON(w, http.StatusCreated, f)
	case errors.Is(err, uploads.ErrForbidden):
		fail(w, http.StatusForbidden, err.Error())
	case errors.Is(err, uploads.ErrTooLarge), errors.As(err, &tooLarge):
		fail(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("the file is over the limit of %d bytes", maxBytes))
	case errors.Is(err, uploads.ErrExists):
		fail(w, http.StatusConflict, err.Error())
	case errors.Is(err, uploads.ErrInvalid):
		fail(w, http.StatusBadRequest, err.Error())
	default:
		slog.Error("upload failed", "err", err)
		fail(w, http.StatusServiceUnavailable, "the file could not be stored")
	}
}

// download hands the bytes of an uploaded file to a person who may read it. It is always
// sent as a download, never as a page the browser would show.
func (s *Server) download(w http.ResponseWriter, r *http.Request) {
	if s.RT.Uploads == nil {
		fail(w, http.StatusNotFound, uploads.ErrNotFound.Error())
		return
	}
	if v := r.URL.Query().Get("version"); v != "" {
		s.downloadVersion(w, r, v)
		return
	}
	f, body, err := s.RT.Uploads.Open(r.Context(), principalFrom(r), r.PathValue("name"))
	switch {
	case errors.Is(err, uploads.ErrNotFound):
		fail(w, http.StatusNotFound, err.Error())
		return
	case errors.Is(err, uploads.ErrDenied):
		fail(w, http.StatusForbidden, err.Error())
		return
	case err != nil:
		slog.Error("download failed", "err", err)
		fail(w, http.StatusServiceUnavailable, "the file is unavailable")
		return
	}
	defer func() { _ = body.Close() }()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(f.Size, 10))
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": f.FileName}))
	_, _ = io.Copy(w, body)
}

// fileAnswer writes the outcome of deleting or restoring an uploaded file.
func fileAnswer(w http.ResponseWriter, v any, err error) {
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, v)
	case errors.Is(err, uploads.ErrNotFound):
		fail(w, http.StatusNotFound, err.Error())
	case errors.Is(err, uploads.ErrNotYours), errors.Is(err, uploads.ErrReadOnly):
		fail(w, http.StatusForbidden, err.Error())
	case errors.Is(err, uploads.ErrGone):
		fail(w, http.StatusGone, err.Error())
	default:
		slog.Error("deleting or restoring a file failed", "err", err)
		fail(w, http.StatusServiceUnavailable, "nothing was done: the change could not be recorded or stored")
	}
}

// deleteFile closes an uploaded file at once; it can be restored until purge_after. A
// file of the two highest classes is not deleted: the answer is 202 with the request
// that waits for security.
func (s *Server) deleteFile(w http.ResponseWriter, r *http.Request) {
	if s.RT.Uploads == nil || s.RT.Requests == nil {
		fail(w, http.StatusNotFound, uploads.ErrNotFound.Error())
		return
	}
	out, err := s.RT.Requests.DeleteFile(r.Context(), principalFrom(r), r.PathValue("name"))
	if err == nil && out.Waiting != nil {
		writeJSON(w, http.StatusAccepted, out)
		return
	}
	fileAnswer(w, out, err)
}

// restoreFile brings a deleted file back within the grace period.
func (s *Server) restoreFile(w http.ResponseWriter, r *http.Request) {
	if s.RT.Uploads == nil {
		fail(w, http.StatusNotFound, uploads.ErrNotFound.Error())
		return
	}
	f, err := s.RT.Uploads.Restore(r.Context(), principalFrom(r), r.PathValue("name"))
	fileAnswer(w, f, err)
}

// settingAnswer writes the restore period in force, or why it could not be read or changed.
func settingAnswer(w http.ResponseWriter, g uploads.GracePeriod, err error) {
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, g)
	case errors.Is(err, uploads.ErrGraceRange):
		fail(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, uploads.ErrNoSettings):
		fail(w, http.StatusServiceUnavailable, err.Error())
	default:
		slog.Error("the restore period could not be read or changed", "err", err)
		fail(w, http.StatusServiceUnavailable, "nothing was changed: the setting could not be recorded or stored")
	}
}

// uploadSettings answers an operator with how long a deleted file can be restored and
// where that period comes from.
func (s *Server) uploadSettings(w http.ResponseWriter, r *http.Request) {
	if s.RT.Uploads == nil {
		fail(w, http.StatusNotFound, uploads.ErrNotFound.Error())
		return
	}
	g, err := s.RT.Uploads.GraceSetting(r.Context())
	settingAnswer(w, g, err)
}

// setUploadSettings stores the restore period an operator chose, in whole days. It
// applies to files deleted from now on, on every process.
func (s *Server) setUploadSettings(w http.ResponseWriter, r *http.Request) {
	if s.RT.Uploads == nil {
		fail(w, http.StatusNotFound, uploads.ErrNotFound.Error())
		return
	}
	var req struct {
		GraceDays *int `json:"grace_days"`
	}
	if !readJSON(w, r, 1<<10, &req) {
		return
	}
	if req.GraceDays == nil {
		settingAnswer(w, uploads.GracePeriod{}, uploads.ErrGraceRange)
		return
	}
	g, err := s.RT.Uploads.SetGrace(r.Context(), operatorName(r), *req.GraceDays)
	settingAnswer(w, g, err)
}

// resetUploadSettings removes the stored restore period, so the configuration's value
// or the default applies again.
func (s *Server) resetUploadSettings(w http.ResponseWriter, r *http.Request) {
	if s.RT.Uploads == nil {
		fail(w, http.StatusNotFound, uploads.ErrNotFound.Error())
		return
	}
	g, err := s.RT.Uploads.ResetGrace(r.Context(), operatorName(r))
	settingAnswer(w, g, err)
}

// deletedFiles lists the deleted files the caller may still restore.
func (s *Server) deletedFiles(w http.ResponseWriter, r *http.Request) {
	if s.RT.Uploads == nil {
		writeJSON(w, http.StatusOK, map[string]any{"files": []any{}})
		return
	}
	list, err := s.RT.Uploads.ListDeleted(r.Context(), principalFrom(r))
	if err != nil {
		slog.Error("listing deleted files failed", "err", err)
		fail(w, http.StatusServiceUnavailable, "the list of deleted files is unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": list})
}

// refused records a change that was not allowed. The answer to the caller is the same
// for a missing object and for a missing privilege.
func (s *Server) refused(r *http.Request, action, object string, extra map[string]string) {
	if !model.ValidName(object, 1, 3) {
		object = "(invalid name)"
	}
	rec := audit.Record{Actor: principalFrom(r).Ref(), Action: action, Object: object, Decision: "deny", Details: details(extra)}
	if err := s.RT.Audit.Write(r.Context(), rec); err != nil {
		slog.Error("audit write failed", "action", rec.Action, "err", err)
	}
}

// editObject changes an object's description and tags. A field left out stays as it is.
func (s *Server) editObject(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Object      string            `json:"object"`
		Description *string           `json:"description"`
		Tags        map[string]string `json:"tags"`
	}
	if !readJSON(w, r, 1<<16, &req) {
		return
	}
	if req.Description == nil && req.Tags == nil {
		fail(w, http.StatusBadRequest, "give a description, tags, or both")
		return
	}
	saved, err := s.RT.Requests.Edit(r.Context(), principalFrom(r), req.Object, req.Description, req.Tags)
	if errors.Is(err, authz.ErrForbidden) {
		s.refused(r, "object.edit_refused", req.Object, nil)
	}
	savedAnswer(w, saved, err)
}

// savedAnswer writes what became of a direct change: applied (200), waiting for approval
// with nothing applied (202), refused for lack of MODIFY or by a change rule (403).
func savedAnswer(w http.ResponseWriter, saved changereq.Saved, err error) {
	switch {
	case errors.Is(err, authz.ErrForbidden):
		// The same answer for a missing object and for a missing privilege.
		fail(w, http.StatusForbidden, "you need MODIFY on this object")
	case errors.Is(err, changereq.ErrRefused):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error(), "refused_by_rule": true})
	case errors.Is(err, tags.ErrNotStored):
		fail(w, http.StatusServiceUnavailable, err.Error())
	case err != nil && len(saved.Waiting) == 0 && !saved.Changed && !isStore(err):
		fail(w, http.StatusBadRequest, err.Error())
	case err != nil:
		slog.Error("saving a change failed", "err", err)
		fail(w, http.StatusServiceUnavailable, "the change could not be stored")
	case !saved.Changed && len(saved.Waiting) > 0:
		writeJSON(w, http.StatusAccepted, answerOf(saved))
	default:
		writeJSON(w, http.StatusOK, answerOf(saved))
	}
}

// isStore tells a failure of the requests table from a change the service does not accept.
func isStore(err error) bool { return strings.HasPrefix(err.Error(), "change requests:") }

func answerOf(saved changereq.Saved) map[string]any {
	out := map[string]any{"changed": saved.Changed, "applied": saved.Changed}
	if len(saved.Waiting) > 0 {
		out["waiting"] = saved.Waiting
	}
	return out
}

// requestAnswer writes the outcome of filing or deciding a request.
func requestAnswer(w http.ResponseWriter, ok int, r changereq.Request, err error) {
	switch {
	case err == nil:
		writeJSON(w, ok, r)
	case errors.Is(err, changereq.ErrNotFound):
		fail(w, http.StatusNotFound, changereq.ErrNotFound.Error())
	case errors.Is(err, changereq.ErrPassedOn):
		// The owner agreed; the rules send the change on to security.
		writeJSON(w, http.StatusAccepted, r)
	case errors.Is(err, changereq.ErrForbidden), errors.Is(err, changereq.ErrOwn):
		fail(w, http.StatusForbidden, err.Error())
	case errors.Is(err, changereq.ErrRefused):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error(), "refused_by_rule": true})
	case errors.Is(err, changereq.ErrStale), errors.Is(err, changereq.ErrClosed):
		// The request comes back with the current and the proposed value.
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "request": r})
	case errors.Is(err, changereq.ErrInvalid):
		fail(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, tags.ErrNotStored):
		fail(w, http.StatusServiceUnavailable, err.Error())
	default:
		slog.Error("change request failed", "err", err)
		fail(w, http.StatusServiceUnavailable, "change requests are unavailable")
	}
}

// exportDescriptions answers the descriptions of a schema's objects and columns as CSV.
// A schema the caller sees nothing of answers like one that does not exist.
func (s *Server) exportDescriptions(w http.ResponseWriter, r *http.Request) {
	schema := r.PathValue("schema")
	var buf bytes.Buffer
	if err := s.RT.Descriptions.Export(principalFrom(r), schema, &buf); err != nil {
		if errors.Is(err, descio.ErrNotFound) {
			fail(w, http.StatusNotFound, err.Error())
			return
		}
		fail(w, http.StatusServiceUnavailable, "the export failed")
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="descriptions-`+schema+`.csv"`)
	_, _ = w.Write(buf.Bytes())
}

// importDescriptions reads a CSV of descriptions. Without apply=true it is a trial run:
// nothing is written and the answer says what each row would do.
func (s *Server) importDescriptions(w http.ResponseWriter, r *http.Request) {
	maxBytes, _ := s.RT.Descriptions.Limits()
	src, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if err != nil {
		// Refused before any row is read.
		fail(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("the file is over the limit of %d bytes", maxBytes))
		return
	}
	res, err := s.RT.Descriptions.Import(r.Context(), principalFrom(r), src, r.URL.Query().Get("apply") != "true")
	switch {
	case errors.Is(err, descio.ErrTooLarge):
		fail(w, http.StatusRequestEntityTooLarge, err.Error())
	case errors.Is(err, descio.ErrFormat):
		fail(w, http.StatusBadRequest, err.Error())
	case err != nil:
		// A change could not be stored: the rows before it were applied and are listed.
		slog.Error("importing descriptions stopped", "err", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "a change could not be stored; the import stopped", "result": res})
	default:
		writeJSON(w, http.StatusOK, res)
	}
}

// fileRequest opens a request to change an object's description or one tag.
func (s *Server) fileRequest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Object string  `json:"object"`
		Field  string  `json:"field"`
		Value  *string `json:"value"`
		Reason string  `json:"reason"`
	}
	if !readJSON(w, r, 1<<16, &req) {
		return
	}
	out, err := s.RT.Requests.File(r.Context(), principalFrom(r), req.Object, req.Field, req.Value, req.Reason)
	requestAnswer(w, http.StatusCreated, out, err)
}

// listRequests lists the requests on an object for whoever may see it.
func (s *Server) listRequests(w http.ResponseWriter, r *http.Request) {
	list, err := s.RT.Requests.List(r.Context(), principalFrom(r), r.PathValue("name"))
	if err != nil {
		requestAnswer(w, 0, changereq.Request{}, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": list})
}

// decideRequest approves, rejects or withdraws a request.
func (s *Server) decideRequest(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		fail(w, http.StatusNotFound, changereq.ErrNotFound.Error())
		return
	}
	var out changereq.Request
	p := principalFrom(r)
	switch r.PathValue("decision") {
	case "approve":
		out, err = s.RT.Requests.Approve(r.Context(), p, id)
	case "withdraw":
		out, err = s.RT.Requests.Withdraw(r.Context(), p, id)
	case "reject":
		var req struct {
			Reason string `json:"reason"`
		}
		if !readJSON(w, r, 1<<16, &req) {
			return
		}
		out, err = s.RT.Requests.Reject(r.Context(), p, id, req.Reason)
	default:
		fail(w, http.StatusNotFound, "a request is approved, rejected or withdrawn")
		return
	}
	requestAnswer(w, http.StatusOK, out, err)
}

// browsable answers whether the caller may see the object; when not, it has already
// answered exactly as for an object that does not exist.
func (s *Server) browsable(w http.ResponseWriter, r *http.Request) (string, bool) {
	name := r.PathValue("name")
	if _, ok := s.RT.Authz.Browse(principalFrom(r), name); !ok {
		fail(w, http.StatusNotFound, "there is no such object, or you may not see it")
		return "", false
	}
	return name, true
}

// objectVersions lists an object's versions, oldest first, for whoever may browse it.
func (s *Server) objectVersions(w http.ResponseWriter, r *http.Request) {
	name, ok := s.browsable(w, r)
	if !ok {
		return
	}
	vs, err := s.RT.Versions.List(r.Context(), name)
	if err != nil {
		slog.Error("reading versions failed", "object", name, "err", err)
		fail(w, http.StatusServiceUnavailable, "the version history is unavailable")
		return
	}
	type version struct {
		versions.Version
		Number string `json:"number"`
	}
	out := make([]version, len(vs))
	for i, v := range vs {
		out[i] = version{Version: v, Number: v.Number()}
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": name, "versions": out})
}

// compareVersions lists every field that differs between two versions of an object.
func (s *Server) compareVersions(w http.ResponseWriter, r *http.Request) {
	name, ok := s.browsable(w, r)
	if !ok {
		return
	}
	vs, err := s.RT.Versions.List(r.Context(), name)
	if err != nil {
		slog.Error("reading versions failed", "object", name, "err", err)
		fail(w, http.StatusServiceUnavailable, "the version history is unavailable")
		return
	}
	from, to := r.URL.Query().Get("from"), r.URL.Query().Get("to")
	diff, err := versions.Compare(vs, from, to)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": name, "from": from, "to": to, "changes": diff})
}

// versionChangeAttempt refuses and records any attempt to change or remove a version.
func (s *Server) versionChangeAttempt(w http.ResponseWriter, r *http.Request) {
	actor := "anonymous"
	if p, err := s.caller(r); err == nil {
		actor = p.Ref()
	}
	object := r.PathValue("name")
	if !model.ValidName(object, 3, 3) {
		object = "(invalid name)"
	}
	rec := audit.Record{Actor: actor, Action: "object.version_modify_attempt", Object: object, Decision: "deny",
		Details: details(map[string]string{"method": r.Method, "path": clip(r.URL.Path, 200)})}
	if err := s.RT.Audit.Write(r.Context(), rec); err != nil {
		slog.Error("audit write failed", "action", rec.Action, "err", err)
	}
	fail(w, http.StatusMethodNotAllowed, "versions are only added by an accepted change")
}

// session tells the web interface whether sign-in is offered and who is signed in. It
// never returns a token: the value it gives is the one a changing request must echo.
func (s *Server) session(w http.ResponseWriter, r *http.Request) {
	m := s.RT.Sessions
	if m == nil {
		writeJSON(w, http.StatusOK, map[string]any{"sign_in": false})
		return
	}
	ses, err := m.Session(r)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"sign_in": true})
		return
	}
	groups := ses.Principal.Groups
	if groups == nil {
		groups = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sign_in": true, "user": ses.Principal.ID, "groups": groups, "csrf": ses.CSRF,
		"security": ses.Principal.InGroup(s.RT.Objects.SecurityGroup()), "operator": s.isOperator(ses.Principal)})
}

// caller resolves who makes the request: a bearer token, or else the session of the web
// interface. A session request that is not a read must come from the interface itself.
func (s *Server) caller(r *http.Request) (model.Principal, error) {
	if tok := bearer(r); tok != "" || s.RT.Sessions == nil {
		return s.RT.Authenticate(tok)
	}
	ses, err := s.RT.Sessions.Session(r)
	if err != nil {
		return model.Principal{}, err
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !s.RT.Sessions.MayChange(r, ses) {
		return model.Principal{}, errors.New("the request does not come from the interface")
	}
	return ses.Principal, nil
}

// user requires the token of an active user, or their session in the web interface.
func (s *Server) user(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.caller(r)
		if err != nil || p.Kind != model.KindUser {
			w.Header().Set("WWW-Authenticate", `Bearer realm="ostrog"`)
			fail(w, http.StatusUnauthorized, "user token required")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
	}
}

// security requires the token of a user in the security group. The admin token is
// not enough: only the security role reads the audit log.
func (s *Server) security(h http.HandlerFunc) http.HandlerFunc {
	return s.user(func(w http.ResponseWriter, r *http.Request) {
		if !principalFrom(r).InGroup(s.RT.Objects.SecurityGroup()) {
			fail(w, http.StatusForbidden, "security role required")
			return
		}
		h(w, r)
	})
}

func principalFrom(r *http.Request) model.Principal {
	p, _ := r.Context().Value(ctxKey{}).(model.Principal)
	return p
}

// audited writes an audit record and reports whether it was written.
// Callers refuse the request when it was not.
func (s *Server) audited(w http.ResponseWriter, r *http.Request, rec audit.Record) bool {
	if err := s.RT.Audit.Write(r.Context(), rec); err != nil {
		slog.Error("audit write failed; refusing", "action", rec.Action, "err", err)
		fail(w, http.StatusServiceUnavailable, "the audit log is unavailable; the request was refused")
		return false
	}
	return true
}

func details(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// metrics serves the Prometheus metrics.
func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	if s.MetricsToken != "" && subtle.ConstantTimeCompare([]byte(bearer(r)), []byte(s.MetricsToken)) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ostrog"`)
		fail(w, http.StatusUnauthorized, "metrics token required")
		return
	}
	s.RT.Metrics.Handler().ServeHTTP(w, r)
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ready reports whether the service can do its job: the audit log answers and a
// policy set is loaded.
func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if _, err := s.RT.Audit.Query(ctx, audit.Filter{Limit: 1}); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "audit log unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ready", "policies": s.RT.Policies.Current().Version(),
		"objects": s.RT.Objects.Len(), "audit": s.RT.Audit.Backend()})
}

func (s *Server) resolvePair(principal, onBehalfOf string) (model.Principal, error) {
	p, err := s.RT.Directory.Resolve(principal)
	if err != nil {
		return model.Principal{}, err
	}
	if onBehalfOf != "" {
		if p.Kind != model.KindServicePrincipal {
			return model.Principal{}, errors.New("only a service principal acts on behalf of a user")
		}
		u, err := s.RT.Directory.Resolve(onBehalfOf)
		if err != nil {
			return model.Principal{}, err
		}
		if u.Kind != model.KindUser {
			return model.Principal{}, errors.New("on_behalf_of must be a user")
		}
		p.OnBehalfOf = &u
	}
	return p, nil
}

// decision explains what a principal would get, without reading anything.
func (s *Server) decision(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Principal  string   `json:"principal"`
		OnBehalfOf string   `json:"on_behalf_of"`
		Object     string   `json:"object"`
		Columns    []string `json:"columns"`
	}
	if !readJSON(w, r, 1<<20, &req) {
		return
	}
	p, err := s.resolvePair(req.Principal, req.OnBehalfOf)
	if err != nil {
		writeJSON(w, http.StatusOK, policy.Decision{Reason: err.Error()})
		return
	}
	_, d := s.RT.Authz.Read(p, req.Object, req.Columns)
	writeJSON(w, http.StatusOK, d)
}

// MaxExplainColumns caps the columns one explanation may name.
const MaxExplainColumns = 500

// explain answers what the policy service would decide for a principal and an object:
// allow or deny, row filters, column masks, the policies behind it and the reason. It
// reads no data. Security asks about anyone; the owner of an object about anyone on that
// object; everyone else about themselves, on objects they may see. Each answer is on record.
func (s *Server) explain(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Principal  string   `json:"principal"`
		OnBehalfOf string   `json:"on_behalf_of"`
		Object     string   `json:"object"`
		Columns    []string `json:"columns"`
	}
	if !readJSON(w, r, 1<<16, &req) {
		return
	}
	me := principalFrom(r)
	if req.Principal == "" {
		req.Principal = me.Ref()
	}
	if !model.ValidName(req.Object, 3, 3) || len(req.Columns) > MaxExplainColumns || len(req.Principal) > 300 || len(req.OnBehalfOf) > 300 {
		fail(w, http.StatusBadRequest, "name an object as catalog.schema.object, and at most "+strconv.Itoa(MaxExplainColumns)+" columns")
		return
	}
	about := map[string]string{"principal": req.Principal}
	if req.OnBehalfOf != "" {
		about["on_behalf_of"] = req.OnBehalfOf
	}
	security := me.InGroup(s.RT.Objects.SecurityGroup())
	self := req.Principal == me.Ref() && req.OnBehalfOf == ""
	if _, sees := s.RT.Authz.Browse(me, req.Object); !security && !sees {
		// The same answer for an object that is not there and one the caller may not see.
		s.refused(r, "access.explain_refused", req.Object, about)
		fail(w, http.StatusNotFound, "there is no such object, or you may not see it")
		return
	}
	if !security && !self && !s.RT.Grants.IsOwner(me, req.Object) {
		s.refused(r, "access.explain_refused", req.Object, about)
		fail(w, http.StatusForbidden, "you may ask about yourself, about anyone on an object you own, or about anyone as security")
		return
	}
	var d policy.Decision
	if self {
		_, d = s.RT.Authz.Read(me, req.Object, req.Columns)
	} else if p, err := s.resolvePair(req.Principal, req.OnBehalfOf); err != nil {
		d = policy.Decision{Reason: err.Error()}
	} else {
		_, d = s.RT.Authz.Read(p, req.Object, req.Columns)
	}
	about["answer"] = "deny"
	if d.Allow {
		about["answer"] = "allow"
	}
	if !s.audited(w, r, audit.Record{Actor: me.Ref(), Action: "access.explain", Object: req.Object, Decision: "allow", Policies: d.Policies, Details: details(about)}) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"principal": req.Principal, "on_behalf_of": req.OnBehalfOf, "object": req.Object, "decision": d})
}

func (s *Server) credentials(w http.ResponseWriter, r *http.Request) {
	ok, why := s.RT.Authz.MayVendCredentials(r.URL.Query().Get("object"))
	writeJSON(w, http.StatusOK, map[string]any{"allowed": ok, "reason": why})
}

func (s *Server) validatePolicies(w http.ResponseWriter, r *http.Request) {
	src, err := io.ReadAll(http.MaxBytesReader(w, r.Body, policy.MaxSourceBytes))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, "policy document is too large")
		return
	}
	set, err := policy.Parse(src, s.RT.Objects.Classes())
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"valid": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": true, "version": set.Version(), "policies": len(set.Policies())})
}

func (s *Server) reloadPolicies(w http.ResponseWriter, r *http.Request) {
	if !s.audited(w, r, audit.Record{Actor: operatorName(r), Action: "policy.reload_requested"}) {
		return
	}
	set, err := s.RT.ReloadPolicies() // writes its own audit record, for both outcomes
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"applied": false, "error": err.Error(), "active": s.RT.Policies.Current().Version()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"applied": true, "version": set.Version()})
}

// reloadChangeRules re-reads the change rules. A set that is invalid, or whose tests
// fail, is refused and the set in force stays.
func (s *Server) reloadChangeRules(w http.ResponseWriter, r *http.Request) {
	if !s.audited(w, r, audit.Record{Actor: operatorName(r), Action: "change_rules.reload_requested"}) {
		return
	}
	set, err := s.RT.ReloadChangeRules() // writes its own audit record, for both outcomes
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"applied": false, "error": err.Error(), "active": s.RT.ChangeRules.Current().Version()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"applied": true, "version": set.Version()})
}

func (s *Server) sync(w http.ResponseWriter, r *http.Request) {
	force := r.URL.Query().Get("force") == "true"
	if !s.audited(w, r, audit.Record{Actor: operatorName(r), Action: "identity.sync_requested", Details: details(map[string]bool{"force": force})}) {
		return
	}
	res, err := s.RT.SyncDirectoryEverywhere(r.Context(), force)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "run": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) discover(w http.ResponseWriter, r *http.Request) {
	if !s.audited(w, r, audit.Record{Actor: operatorName(r), Action: "catalog.discovery_requested"}) {
		return
	}
	res, err := s.RT.DiscoverEverywhere(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "run": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) issueToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Principal string `json:"principal"` // typed: user:ID or sp:ID
	}
	if !readJSON(w, r, 1<<16, &req) {
		return
	}
	if !s.RT.Config.OwnTokens() {
		fail(w, http.StatusForbidden, config.ErrOwnTokensOff.Error())
		return
	}
	if _, err := s.RT.Directory.Resolve(req.Principal); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	// The record comes first: a token that is not on record is never handed out.
	if !s.audited(w, r, audit.Record{Actor: "admin", Action: "token.issue", Object: req.Principal, Decision: "allow"}) {
		return
	}
	tok, exp, err := s.RT.IssueToken(req.Principal)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"token": tok, "expires": exp.UTC().Format(time.RFC3339)})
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
	if errors.Join(err1, err2) != nil {
		fail(w, http.StatusBadRequest, "from and to must be RFC 3339 times")
		return
	}
	limit := 0
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			fail(w, http.StatusBadRequest, "limit must be a positive number")
			return
		}
		limit = n
	}
	var before int64
	if v := q.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			fail(w, http.StatusBadRequest, "before must be the number of a record")
			return
		}
		before = n
	}
	if o := q.Get("order"); o != "" && o != "newest" && o != "oldest" {
		fail(w, http.StatusBadRequest, "order must be newest or oldest")
		return
	}
	if len(q.Get("q")) > 200 {
		fail(w, http.StatusBadRequest, "the search text is too long")
		return
	}
	f := audit.Filter{Text: q.Get("q"), Before: before, Newest: q.Get("order") == "newest", Actor: q.Get("actor"), OnBehalfOf: q.Get("on_behalf_of"), Object: q.Get("object"), Action: q.Get("action"),
		Decision: q.Get("decision"), RequestID: q.Get("request_id"), From: from, To: to, Limit: limit}
	// Reading the audit log is itself on record.
	if !s.audited(w, r, audit.Record{Actor: principalFrom(r).Ref(), Action: "audit.query", Decision: "allow", Details: details(map[string]string{"query": clip(r.URL.RawQuery, 1000)})}) {
		return
	}
	recs, err := s.RT.Audit.Query(r.Context(), f)
	if err != nil {
		fail(w, http.StatusInternalServerError, "audit query failed")
		return
	}
	if recs == nil {
		recs = []audit.Record{}
	}
	out := map[string]any{"records": recs}
	if q.Get("summary") == "true" {
		sum, err := s.RT.Audit.Summarize(r.Context(), f)
		if err != nil {
			fail(w, http.StatusInternalServerError, "audit query failed")
			return
		}
		out["summary"] = sum
	}
	writeJSON(w, http.StatusOK, out)
}

func clip(v string, n int) string {
	if len(v) > n {
		return v[:n]
	}
	return v
}

func (s *Server) verifyAudit(w http.ResponseWriter, r *http.Request) {
	res, err := s.RT.Audit.Verify(r.Context())
	if err != nil {
		fail(w, http.StatusInternalServerError, "audit verification failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"intact": res.FirstBroken == 0, "first_broken_seq": res.FirstBroken, "head": res.Head})
}

// auditChangeAttempt refuses every attempt to change the log and records the attempt.
func (s *Server) auditChangeAttempt(w http.ResponseWriter, r *http.Request) {
	actor := "anonymous"
	if p, err := s.caller(r); err == nil {
		actor = p.Ref()
	} else if s.isAdmin(r) {
		actor = "admin"
	}
	rec := audit.Record{Actor: actor, Action: "audit.modify_attempt", Decision: "deny",
		Details: details(map[string]string{"method": r.Method, "path": clip(r.URL.Path, 200), "remote": r.RemoteAddr})}
	if err := s.RT.Audit.Write(r.Context(), rec); err != nil {
		slog.Error("audit write failed", "action", rec.Action, "err", err)
	}
	fail(w, http.StatusMethodNotAllowed, "the audit log is append-only")
}

// listReviews lists the requests that wait for security: lowerings of a data class and
// whatever the change rules send there. They are decided like any other request.
func (s *Server) listReviews(w http.ResponseWriter, r *http.Request) {
	list, err := s.RT.Requests.Queue(r.Context(), principalFrom(r))
	if err != nil {
		slog.Error("reading the review queue failed", "err", err)
		fail(w, http.StatusServiceUnavailable, "the review queue is unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reviews": list})
}

// Limits of the first page: how many changes it shows, and how far back it looks for
// ones the person may see.
const (
	homeChanges = 8
	homeLooked  = 300
)

// home answers the first page: what waits for the caller, and the latest changes to the
// objects they may see.
func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	waiting, err := s.RT.Requests.Waiting(r.Context(), p)
	if err != nil {
		slog.Error("reading what waits failed", "err", err)
		fail(w, http.StatusServiceUnavailable, "the change requests are unavailable")
		return
	}
	latest, err := s.RT.Versions.Latest(r.Context(), homeLooked)
	if err != nil {
		slog.Error("reading the latest changes failed", "err", err)
		fail(w, http.StatusServiceUnavailable, "the latest changes are unavailable")
		return
	}
	type change struct {
		versions.Version
		Number string `json:"number"`
	}
	changes := []change{}
	for _, v := range latest {
		if _, ok := s.RT.Authz.Browse(p, v.Object); ok && len(changes) < homeChanges {
			changes = append(changes, change{Version: v, Number: v.Number()})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"waiting": waiting, "changes": changes})
}

func (s *Server) setClass(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Object string `json:"object"`
		Class  string `json:"class"`
	}
	if !readJSON(w, r, 1<<16, &req) {
		return
	}
	saved, err := s.RT.Requests.SetClass(r.Context(), principalFrom(r), req.Object, req.Class)
	if errors.Is(err, authz.ErrForbidden) {
		// The attempt is on record whether the object is missing or the privilege is.
		s.refused(r, "object.class_change_refused", req.Object, map[string]string{"class": clip(req.Class, 64)})
	}
	if err == nil && !saved.Changed && len(saved.Waiting) == 0 {
		saved.Changed = true // the object already has this class: nothing to wait for
	}
	savedAnswer(w, saved, err)
}
