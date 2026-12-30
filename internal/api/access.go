// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"errors"
	"log/slog"
	"net/http"
	"sort"
	"strings"

	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/model"
)

// The privileges that mean something at each level: 1 is a catalog, 2 a schema, 3 an object.
var privilegesAt = map[int][]grants.Privilege{
	1: grants.All,
	2: {grants.UseSchema, grants.Browse, grants.Select, grants.Modify, grants.CreateTable, grants.CreateVolume, grants.CreateFunction, grants.CreateModel, grants.Manage},
	3: {grants.Browse, grants.Select, grants.Modify, grants.Manage},
}

func levelOf(name string) int { return strings.Count(name, ".") + 1 }

// aPerson reports whether p is a person acting for themselves. Only people change access.
func aPerson(p model.Principal) bool { return p.Kind == model.KindUser && p.OnBehalfOf == nil }

func (s *Server) isSecurity(p model.Principal) bool {
	return aPerson(p) && p.InGroup(s.RT.Objects.SecurityGroup())
}

// securables lists every catalog, schema and object there is something to say about.
func (s *Server) securables() []string {
	seen := map[string]bool{}
	add := func(name string) {
		for _, a := range model.Ancestors(name) {
			seen[a] = true
		}
	}
	for _, sch := range s.RT.Objects.Schemas() {
		add(sch)
	}
	for _, o := range s.RT.Objects.List() {
		seen[o.Name] = true
	}
	for _, n := range s.RT.Grants.Securables() {
		// A name of three parts that is not registered is closed to everybody anyway.
		if levelOf(n) < 3 {
			add(n)
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// grantLine is one privilege somebody holds on a securable, and where it was given.
type grantLine struct {
	Grantee   string           `json:"grantee"`
	Privilege grants.Privilege `json:"privilege"`
	// From is the securable the grant is on: the one asked about, or one above it.
	From string `json:"from"`
}

type accessPage struct {
	Name  string `json:"name"`
	Level int    `json:"level"`
	Owner string `json:"owner"`
	// OwnerFrom is where the owner is set, when that is above this securable.
	OwnerFrom   string             `json:"owner_from,omitempty"`
	MayManage   bool               `json:"may_manage"`
	MayTransfer bool               `json:"may_transfer"`
	Privileges  []grants.Privilege `json:"privileges"`
	// Mine are the privileges the person who asks holds here, however they got them.
	Mine []grants.Privilege `json:"mine"`
	// Grants is everybody's: only for those who manage the securable, and for security.
	Grants []grantLine `json:"grants"`
	// Listed says that Grants was given at all; false means "not for you", not "none".
	Listed bool `json:"listed"`
}

func (s *Server) accessOf(p model.Principal, name string) accessPage {
	g := s.RT.Grants
	out := accessPage{Name: name, Level: levelOf(name), MayManage: aPerson(p) && g.MayManage(p, name), MayTransfer: aPerson(p) && g.MayTransfer(p, name),
		Privileges: privilegesAt[levelOf(name)], Mine: []grants.Privilege{}, Grants: []grantLine{}}
	for _, a := range model.Ancestors(name) {
		if o := g.Owner(a); o != "" {
			out.Owner = o
			if a != name {
				out.OwnerFrom = a
			}
			break
		}
	}
	for _, priv := range out.Privileges {
		if g.Has(p, priv, name) {
			out.Mine = append(out.Mine, priv)
		}
	}
	if out.Listed = out.MayManage || s.isSecurity(p); !out.Listed {
		return out
	}
	for _, a := range model.Ancestors(name) {
		for grantee, privs := range g.Grants(a) {
			for _, priv := range privs {
				out.Grants = append(out.Grants, grantLine{Grantee: grantee, Privilege: priv, From: a})
			}
		}
	}
	sort.SliceStable(out.Grants, func(i, j int) bool {
		a, b := out.Grants[i], out.Grants[j]
		if a.Grantee != b.Grantee {
			return a.Grantee < b.Grantee
		}
		if a.From != b.From {
			return len(a.From) > len(b.From)
		}
		return a.Privilege < b.Privilege
	})
	return out
}

// seesAccess reports whether p may open the access page of a securable that exists: who
// manages it or may browse it, and security.
func (s *Server) seesAccess(p model.Principal, name string) bool {
	if s.isSecurity(p) || s.RT.Grants.MayManage(p, name) {
		return true
	}
	if levelOf(name) == 3 {
		_, ok := s.RT.Authz.Browse(p, name)
		return ok
	}
	return s.RT.Grants.CanBrowse(p, name)
}

func (s *Server) exists(name string) bool {
	if !model.ValidName(name, 1, 3) {
		return false
	}
	if levelOf(name) == 3 {
		_, ok := s.RT.Objects.Get(name)
		return ok
	}
	for _, n := range s.securables() {
		if n == name {
			return true
		}
	}
	return false
}

// listAccess lists the securables whose access p may look at.
func (s *Server) listAccess(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	type line struct {
		Name      string `json:"name"`
		Level     int    `json:"level"`
		Type      string `json:"type,omitempty"`
		DataClass string `json:"data_class,omitempty"`
		Owner     string `json:"owner,omitempty"`
		// Grants is how many grants are given on this very securable; for those who may list them.
		Grants    int  `json:"grants"`
		MayManage bool `json:"may_manage"`
	}
	out := []line{}
	for _, name := range s.securables() {
		if !s.seesAccess(p, name) {
			continue
		}
		l := line{Name: name, Level: levelOf(name), Owner: s.RT.Grants.Owner(name), MayManage: aPerson(p) && s.RT.Grants.MayManage(p, name)}
		if l.MayManage || s.isSecurity(p) {
			for _, privs := range s.RT.Grants.Grants(name) {
				l.Grants += len(privs)
			}
		}
		if res, ok := s.RT.Objects.Get(name); ok {
			l.Type, l.DataClass = res.Type, res.DataClass
		}
		out = append(out, l)
	}
	writeJSON(w, http.StatusOK, map[string]any{"securables": out})
}

const noSecurable = "there is no such catalog, schema or object, or you may not see it"

func (s *Server) access(w http.ResponseWriter, r *http.Request) {
	p, name := principalFrom(r), r.PathValue("name")
	if !s.exists(name) || !s.seesAccess(p, name) {
		fail(w, http.StatusNotFound, noSecurable)
		return
	}
	writeJSON(w, http.StatusOK, s.accessOf(p, name))
}

// changeAccess gives or takes privileges, or gives the securable another owner. Each
// privilege is its own change with its own audit record. The answer is the access page
// as it is afterwards.
func (s *Server) changeAccess(w http.ResponseWriter, r *http.Request) {
	p, name, op := principalFrom(r), r.PathValue("name"), r.PathValue("op")
	var req struct {
		Grantee    string             `json:"grantee"`
		Privileges []grants.Privilege `json:"privileges"`
	}
	if !readJSON(w, r, 1<<14, &req) {
		return
	}
	if !s.exists(name) || !s.seesAccess(p, name) {
		fail(w, http.StatusNotFound, noSecurable)
		return
	}
	var err error
	switch op {
	case "grant", "revoke":
		if len(req.Privileges) == 0 {
			fail(w, http.StatusBadRequest, "name at least one privilege")
			return
		}
		for _, priv := range req.Privileges {
			// Any known privilege can be taken away; only a meaningful one can be given.
			if !hasPrivilege(grants.All, priv) || (op == "grant" && !hasPrivilege(privilegesAt[levelOf(name)], priv)) {
				fail(w, http.StatusBadRequest, "this privilege cannot be given here")
				return
			}
		}
		if !aPerson(p) || !s.RT.Grants.MayManage(p, name) {
			err = grants.ErrForbidden
			break
		}
		for _, priv := range req.Privileges {
			if op == "grant" {
				err = s.RT.Grants.Grant(p, name, req.Grantee, priv)
			} else {
				err = s.RT.Grants.Revoke(p, name, req.Grantee, priv)
			}
			if err != nil {
				break
			}
		}
	case "owner":
		if !aPerson(p) {
			err = grants.ErrForbidden
			break
		}
		err = s.RT.Grants.TransferOwnership(p, name, req.Grantee)
	default:
		fail(w, http.StatusNotFound, "there is no such action")
		return
	}
	switch {
	case err == nil:
		// Giving up ownership can end the right to see the page.
		if !s.seesAccess(p, name) {
			writeJSON(w, http.StatusOK, map[string]any{"name": name, "hidden": true})
			return
		}
		writeJSON(w, http.StatusOK, s.accessOf(p, name))
	case errors.Is(err, grants.ErrForbidden):
		s.refused(r, "grant.refused", name, map[string]string{"op": op, "grantee": clip(req.Grantee, 300)})
		fail(w, http.StatusForbidden, "only the owner or a holder of MANAGE may change access here")
	case errors.Is(err, grants.ErrNoTable):
		fail(w, http.StatusServiceUnavailable, err.Error())
	case errors.Is(err, grants.ErrNotRecorded):
		slog.Error("a change of access was not made", "err", err)
		fail(w, http.StatusServiceUnavailable, grants.ErrNotRecorded.Error())
	default:
		fail(w, http.StatusBadRequest, "nobody with this name can receive access: use an active user, a known group or an agent")
	}
}

func hasPrivilege(list []grants.Privilege, p grants.Privilege) bool {
	for _, x := range list {
		if x == p {
			return true
		}
	}
	return false
}

// managesSomething reports whether p manages at least one securable.
func (s *Server) managesSomething(p model.Principal) bool {
	if !aPerson(p) {
		return false
	}
	for _, n := range s.securables() {
		if s.RT.Grants.MayManage(p, n) {
			return true
		}
	}
	return false
}

// principals lists who can receive access, for those who give it and for security.
func (s *Server) principals(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	if !s.isSecurity(p) && !s.managesSomething(p) {
		fail(w, http.StatusForbidden, "only those who manage access may list people and groups")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"principals": s.RT.Directory.Entries()})
}

// principalAccess lists what one principal was given: directly, through a group, or as
// an owner. The answer covers only what the person who asks manages; security sees all.
func (s *Server) principalAccess(w http.ResponseWriter, r *http.Request) {
	p, ref := principalFrom(r), r.PathValue("ref")
	all := s.isSecurity(p)
	if !all && !s.managesSomething(p) && ref != p.Ref() {
		fail(w, http.StatusForbidden, "only those who manage access may look at another person's")
		return
	}
	refs := []string{}
	for _, e := range s.RT.Directory.Entries() {
		if e.Ref == ref {
			refs = append(refs, ref)
			for _, g := range e.Groups {
				refs = append(refs, model.PrefixGroup+g)
			}
		}
	}
	if len(refs) == 0 {
		fail(w, http.StatusNotFound, "there is no such person, group or agent")
		return
	}
	type line struct {
		Name       string             `json:"name"`
		Via        string             `json:"via"` // the principal itself, or its group
		Owner      bool               `json:"owner,omitempty"`
		Privileges []grants.Privilege `json:"privileges,omitempty"`
	}
	out := []line{}
	for _, name := range s.RT.Grants.Securables() {
		if !all && ref != p.Ref() && !s.RT.Grants.MayManage(p, name) {
			continue
		}
		owner, given := s.RT.Grants.Owner(name), s.RT.Grants.Grants(name)
		for _, via := range refs {
			if owner == via || len(given[via]) > 0 {
				out = append(out, line{Name: name, Via: via, Owner: owner == via, Privileges: given[via]})
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"principal": ref, "access": out})
}
