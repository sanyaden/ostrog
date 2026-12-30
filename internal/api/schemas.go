// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/catalog"
	"github.com/sanyaden/ostrog/internal/config"
	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/schemas"
	"github.com/sanyaden/ostrog/internal/uploads"
)

// schemaLine is what the interface shows about a schema.
type schemaLine struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// DataClass is what a new object of the schema takes; "" keeps new objects closed.
	DataClass string `json:"data_class,omitempty"`
	MaxClass  string `json:"max_class,omitempty"`
	Owner     string `json:"owner,omitempty"`
	Source    string `json:"source,omitempty"`
	// Objects counts the objects of the schema the caller may see, by type.
	Objects map[string]int `json:"objects"`
	Total   int            `json:"total"`
	// Unsorted is how many objects wait for a class; only for operators and security.
	Unsorted    int  `json:"unsorted,omitempty"`
	MayAddFiles bool `json:"may_add_files"`
	MayDescribe bool `json:"may_describe"`
	MayClassify bool `json:"may_classify"`
}

func (s *Server) seesUnsorted(p model.Principal) bool { return s.isOperator(p) || s.isSecurity(p) }

func (s *Server) schemaLines(p model.Principal) []schemaLine {
	seen := s.RT.SeenSchemas()
	all := map[string]*schemaLine{}
	add := func(name string) *schemaLine {
		if l := all[name]; l != nil {
			return l
		}
		st := s.RT.StoredSchema(name)
		l := &schemaLine{Name: name, Description: st.Description, DataClass: s.RT.Objects.SchemaDefault(name), MaxClass: s.RT.Objects.SchemaMax(name), Source: seen[name], Objects: map[string]int{}}
		for _, a := range model.Ancestors(name) {
			if l.Owner = s.RT.Grants.Owner(a); l.Owner != "" {
				break
			}
		}
		person := aPerson(p)
		l.MayAddFiles = s.RT.Uploads != nil && person && s.RT.Grants.Has(p, grants.CreateVolume, name)
		l.MayDescribe = person && s.RT.Grants.Has(p, grants.Modify, name)
		l.MayClassify = s.isSecurity(p)
		all[name] = l
		return l
	}
	for n := range seen {
		add(n)
	}
	for _, n := range s.RT.Objects.Schemas() {
		add(n)
	}
	for _, o := range s.RT.Objects.List() {
		if _, ok := s.RT.Authz.Browse(p, o.Name); ok {
			c, sch, _ := model.SplitName(o.Name)
			l := add(c + "." + sch)
			l.Objects[o.Type]++
			l.Total++
		}
	}
	wide := s.seesUnsorted(p)
	if wide {
		for _, f := range s.RT.Unsorted() {
			c, sch, _ := model.SplitName(f.Name)
			add(c+"."+sch).Unsorted++
		}
	}
	out := []schemaLine{}
	for name, l := range all {
		visible := wide || l.Total > 0
		for _, priv := range privilegesAt[2] {
			visible = visible || s.RT.Grants.Has(p, priv, name)
		}
		if visible {
			out = append(out, *l)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// catalogsFor lists the catalogs p may make a schema in: those of Unity Catalog that
// ostrog reads, where p holds CREATE_SCHEMA.
func (s *Server) catalogsFor(p model.Principal) []string {
	out := []string{}
	if s.RT.Catalog == nil || !aPerson(p) || !s.RT.Schemas.Ready() {
		return out
	}
	for _, c := range s.RT.Config.UnityCatalog.DiscoverCatalogs {
		if s.RT.Grants.Has(p, grants.CreateSchema, c) {
			out = append(out, c)
		}
	}
	return out
}

func (s *Server) listSchemas(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	writeJSON(w, http.StatusOK, map[string]any{"schemas": s.schemaLines(p), "create_in": s.catalogsFor(p), "classes": s.RT.Objects.Classes(), "sees_unsorted": s.seesUnsorted(p)})
}

const noSchema = "there is no such schema, or you may not see it"

func (s *Server) schemaLine(p model.Principal, name string) (schemaLine, bool) {
	for _, l := range s.schemaLines(p) {
		if l.Name == name {
			return l, true
		}
	}
	return schemaLine{}, false
}

func (s *Server) schema(w http.ResponseWriter, r *http.Request) {
	l, ok := s.schemaLine(principalFrom(r), r.PathValue("name"))
	if !ok {
		fail(w, http.StatusNotFound, noSchema)
		return
	}
	writeJSON(w, http.StatusOK, l)
}

// note writes the audit record of a change to a schema; without it nothing is changed.
func (s *Server) note(ctx context.Context, w http.ResponseWriter, p model.Principal, action, object, detail string) bool {
	if err := s.RT.Audit.Write(ctx, audit.Record{Actor: p.Ref(), Action: action, Object: object, Decision: "allow", Details: details(map[string]string{"detail": detail})}); err != nil {
		slog.Error("audit write failed; nothing is changed", "action", action, "err", err)
		fail(w, http.StatusServiceUnavailable, "the audit log is unavailable; nothing was changed")
		return false
	}
	return true
}

// createSchema makes a schema in Unity Catalog, with the class its new objects take. Who
// makes it owns it.
func (s *Server) createSchema(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Catalog     string `json:"catalog"`
		Name        string `json:"name"`
		Description string `json:"description"`
		DataClass   string `json:"data_class"`
	}
	if !readJSON(w, r, 1<<14, &req) {
		return
	}
	p, full := principalFrom(r), req.Catalog+"."+req.Name
	allowed := false
	for _, c := range s.catalogsFor(p) {
		allowed = allowed || c == req.Catalog
	}
	if !allowed {
		s.refused(r, "schema.create_refused", full, nil)
		fail(w, http.StatusForbidden, "you may not make a schema in this catalog")
		return
	}
	switch {
	case !model.ValidName(full, 2, 2) || req.Name != strings.ToLower(req.Name):
		fail(w, http.StatusBadRequest, "the name may hold small Latin letters, digits, '_' and '-'")
		return
	case len(req.Description) > uploads.MaxDescription:
		fail(w, http.StatusBadRequest, "the description is too long")
		return
	case req.DataClass == "" || s.RT.Objects.CheckSchemaClass(full, req.DataClass) != nil:
		fail(w, http.StatusBadRequest, "choose a data class for the schema's new objects")
		return
	}
	if !s.note(r.Context(), w, p, "schema.create", full, "class "+req.DataClass) {
		return
	}
	undone := func(err error) {
		slog.Error("a schema was not made", "schema", full, "err", err)
		_ = s.RT.Audit.Write(context.WithoutCancel(r.Context()), audit.Record{Actor: p.Ref(), Action: "schema.not_created", Object: full, Decision: "deny"})
	}
	switch err := s.RT.Catalog.CreateSchema(r.Context(), req.Catalog, req.Name, req.Description); {
	case errors.Is(err, catalog.ErrExists):
		undone(err)
		fail(w, http.StatusConflict, "the catalog already has a schema of this name")
		return
	case err != nil:
		undone(err)
		fail(w, http.StatusBadGateway, "the catalog did not make the schema")
		return
	}
	// The schema exists now. What fails below leaves it closed, and says so.
	if err := errors.Join(s.RT.Grants.AssignOwner(p, full, p.Ref()), s.RT.SetSchema(r.Context(), schemas.Schema{Name: full, Description: req.Description, DataClass: req.DataClass, ChangedBy: p.Ref()})); err != nil {
		slog.Error("a schema was made but not set up", "schema", full, "err", err)
		fail(w, http.StatusServiceUnavailable, "the schema was made in the catalog, but its owner and class could not be stored; it stays closed")
		return
	}
	l, _ := s.schemaLine(p, full)
	writeJSON(w, http.StatusCreated, l)
}

// changeSchema changes a schema's description, or the class its new objects take. The
// class is for security alone: it opens what the discovery kept closed.
func (s *Server) changeSchema(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Description *string `json:"description"`
		DataClass   *string `json:"data_class"`
	}
	if !readJSON(w, r, 1<<14, &req) {
		return
	}
	p, name := principalFrom(r), r.PathValue("name")
	l, ok := s.schemaLine(p, name)
	switch {
	case !ok:
		fail(w, http.StatusNotFound, noSchema)
		return
	case (req.Description != nil && !l.MayDescribe) || (req.DataClass != nil && !l.MayClassify):
		s.refused(r, "schema.change_refused", name, nil)
		fail(w, http.StatusForbidden, "the description is changed by who holds MODIFY on the schema, the class by security")
		return
	case req.Description != nil && len(*req.Description) > uploads.MaxDescription:
		fail(w, http.StatusBadRequest, "the description is too long")
		return
	case req.DataClass != nil && s.RT.Objects.CheckSchemaClass(name, *req.DataClass) != nil:
		fail(w, http.StatusBadRequest, "this class is not known, or is above the schema's limit")
		return
	case !s.RT.Schemas.Ready():
		fail(w, http.StatusServiceUnavailable, schemas.ErrNoTable.Error())
		return
	}
	next, was := s.RT.StoredSchema(name), l.DataClass
	next.ChangedBy = p.Ref()
	if req.Description != nil {
		next.Description = *req.Description
		if !s.note(r.Context(), w, p, "schema.describe", name, "description") {
			return
		}
	}
	if req.DataClass != nil {
		next.DataClass = *req.DataClass
		if !s.note(r.Context(), w, p, "schema.classify", name, was+" -> "+next.DataClass) {
			return
		}
	}
	if err := s.RT.SetSchema(r.Context(), next); err != nil {
		slog.Error("a schema was not changed", "schema", name, "err", err)
		fail(w, http.StatusServiceUnavailable, "the change could not be stored; nothing was changed")
		return
	}
	if req.DataClass != nil && l.Unsorted > 0 {
		// Register what waited, here and in the other processes. The class is in force
		// either way; a catalog that does not answer now is read on schedule.
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		if _, err := s.RT.DiscoverEverywhere(ctx); err != nil {
			slog.Warn("discovery after a class was given to a schema", "err", err)
		}
	}
	l, _ = s.schemaLine(p, name)
	writeJSON(w, http.StatusOK, l)
}

// unsorted lists what the discovery found and left closed for want of a class.
func (s *Server) unsorted(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	if !s.seesUnsorted(p) {
		fail(w, http.StatusForbidden, "operators or security role required")
		return
	}
	type group struct {
		Schema  string         `json:"schema"`
		Source  string         `json:"source"`
		Max     string         `json:"max_class,omitempty"`
		Objects []config.Found `json:"objects"`
	}
	src, groups := s.RT.SeenSchemas(), []*group{}
	for _, f := range s.RT.Unsorted() {
		c, sch, _ := model.SplitName(f.Name)
		name := c + "." + sch
		if len(groups) == 0 || groups[len(groups)-1].Schema != name {
			groups = append(groups, &group{Schema: name, Source: src[name], Max: s.RT.Objects.SchemaMax(name)})
		}
		g := groups[len(groups)-1]
		g.Objects = append(g.Objects, f)
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": groups, "classes": s.RT.Objects.Classes(), "may_classify": s.isSecurity(p) && s.RT.Schemas.Ready()})
}
