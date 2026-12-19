// Package authz combines grants, object metadata and policies into one decision.
package authz

import (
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
	// Empty means only filtered or masked objects are gateway-only.
	GatewayOnlyClass string
}

// actors returns the principals whose grants must all allow: the caller and,
// for an agent, the user it acts for.
func actors(p model.Principal) []model.Principal {
	agent := p
	agent.OnBehalfOf = nil
	out := []model.Principal{agent}
	if p.OnBehalfOf != nil {
		out = append(out, *p.OnBehalfOf)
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
			return res, policy.Decision{Reason: x.ID + " has no SELECT on " + name}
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
			return res, false
		}
	}
	return res, true
}

// MayVendCredentials reports whether storage credentials may be handed out for the object.
// Unregistered objects are refused, so a forgotten registration fails closed.
func (a *Authorizer) MayVendCredentials(name string) (bool, string) {
	res, ok := a.Objects.Get(name)
	if !ok {
		return false, "object is not registered with ostrog"
	}
	if a.GatewayOnlyClass != "" {
		l := a.Objects.Classes()
		if l.Rank(res.DataClass) >= l.Rank(a.GatewayOnlyClass) {
			return false, "data class " + res.DataClass + " is readable only through the gateway"
		}
	}
	if prot, why := a.Policies.Current().Protected(res); prot {
		return false, why + " applies; read through the gateway"
	}
	return true, ""
}
