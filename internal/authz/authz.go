// Package authz combines grants, object metadata and policies into one decision.
package authz

import (
	"errors"

	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/policy"
	"github.com/sanyaden/ostrog/internal/tags"
)

// Authorizer answers read, browse and credential-vending questions.
type Authorizer struct {
	Grants   *grants.Store
	Objects  *tags.Registry
	Policies *policy.Store
	// GatewayOnlyClass: objects at or above this class are readable only through the gateway.
	// Empty means only objects that a policy applies to are gateway-only.
	GatewayOnlyClass string
}

// actors returns the principals whose grants must all allow: the caller and,
// for an agent, the user it acts for.
func actors(p model.Principal) []model.Principal {
	agent := p
	agent.OnBehalfOf = nil
	out := []model.Principal{agent}
	if p.OnBehalfOf != nil {
		user := *p.OnBehalfOf
		user.OnBehalfOf = nil
		out = append(out, user)
	}
	return out
}

// Read decides whether p may read columns of the named object, and with which filters and masks.
// Unregistered objects are denied.
func (a *Authorizer) Read(p model.Principal, name string, columns []string) (model.Resource, policy.Decision) {
	res, ok := a.Objects.Get(name)
	if !ok {
		return model.Resource{Name: name}, policy.Decision{Reason: "object is not registered"}
	}
	for _, x := range actors(p) {
		if !a.Grants.CanRead(x, name) {
			return res, policy.Decision{Reason: x.Ref() + " has no SELECT on " + name}
		}
	}
	return res, a.Policies.Current().Decide(p, res, columns)
}

// Browse reports whether p (and the user it acts for) may see the object's metadata.
func (a *Authorizer) Browse(p model.Principal, name string) (model.Resource, bool) {
	res, ok := a.Objects.Get(name)
	if !ok {
		return model.Resource{}, false
	}
	for _, x := range actors(p) {
		if !a.Grants.CanBrowse(x, name) {
			return model.Resource{}, false
		}
	}
	return res, true
}

// BrowseSchema reports whether p may see at least one object in catalog.schema,
// or holds a privilege on the schema itself.
func (a *Authorizer) BrowseSchema(p model.Principal, schema string) bool {
	all := true
	for _, x := range actors(p) {
		if !a.Grants.CanBrowse(x, schema) {
			all = false
		}
	}
	if all {
		return true
	}
	for _, res := range a.Objects.List() {
		c, s, _ := model.SplitName(res.Name)
		if c+"."+s != schema {
			continue
		}
		if _, ok := a.Browse(p, res.Name); ok {
			return true
		}
	}
	return false
}

// GatewayOnly reports whether the object must be read through the gateway, and why.
// Unregistered objects are gateway-only, so a forgotten registration fails closed.
func (a *Authorizer) GatewayOnly(name string) (bool, string) {
	res, ok := a.Objects.Get(name)
	if !ok {
		return true, "object is not registered with ostrog"
	}
	if a.GatewayOnlyClass != "" {
		l := a.Objects.Classes()
		if l.Rank(res.DataClass) >= l.Rank(a.GatewayOnlyClass) {
			return true, "data class " + res.DataClass + " is readable only through the gateway"
		}
	}
	if prot, why := a.Policies.Current().Protected(res); prot {
		return true, why + " applies; read through the gateway"
	}
	return false, ""
}

// MayVendCredentials reports whether storage credentials may be handed out for the object.
func (a *Authorizer) MayVendCredentials(name string) (bool, string) {
	only, why := a.GatewayOnly(name)
	return !only, why
}

// ErrForbidden is returned when the caller lacks the privilege for a change.
var ErrForbidden = errors.New("forbidden")

// Reasons a change is not allowed. The interface shows a text for each.
const (
	ReasonNeedsModify = "needs_modify" // the person holds no MODIFY on the object
	ReasonNotAPerson  = "not_a_person" // agents and service principals do not change metadata
)

// MayChangeClass reports whether p may change the object's data class, and if not, why.
// It is the check SetClass itself applies.
func (a *Authorizer) MayChangeClass(p model.Principal, name string) (bool, string) {
	if p.Kind != model.KindUser || p.OnBehalfOf != nil {
		return false, ReasonNotAPerson
	}
	if _, ok := a.Objects.Get(name); !ok || !a.Grants.Has(p, grants.Modify, name) {
		return false, ReasonNeedsModify
	}
	return true, ""
}

// MayEdit reports whether p may change the object's description and tags, and if not,
// why. It is the check Edit itself applies, and the same one a class change needs.
func (a *Authorizer) MayEdit(p model.Principal, name string) (bool, string) {
	return a.MayChangeClass(p, name)
}

// Edit changes an object's description and tags on behalf of p, who must hold MODIFY on
// it. A nil comment or nil tags leaves that part as it is. It reports whether anything
// changed.
func (a *Authorizer) Edit(p model.Principal, name string, comment *string, newTags map[string]string) (bool, error) {
	if ok, _ := a.MayEdit(p, name); !ok {
		return false, ErrForbidden
	}
	return a.Objects.Edit(p, name, comment, newTags)
}

// SetClass changes an object's data class on behalf of p, who must hold MODIFY on it
// (or own it). Raising applies at once; lowering opens a review unless p is in the
// security group. An agent may not change classes.
func (a *Authorizer) SetClass(p model.Principal, name, class string) (*tags.Review, error) {
	if ok, _ := a.MayChangeClass(p, name); !ok {
		return nil, ErrForbidden
	}
	return a.Objects.SetClass(p, name, class)
}
