// Package model holds the types shared by every Ostrog service.
package model

import (
	"fmt"
	"strings"
)

// Kind is the kind of a principal.
type Kind string

const (
	KindUser             Kind = "user"
	KindGroup            Kind = "group"
	KindServicePrincipal Kind = "service_principal"
)

// Principal is a caller as seen by policies: a user or a service principal,
// with its resolved groups and attributes. An agent acting for a user carries
// that user in OnBehalfOf.
type Principal struct {
	ID         string            `json:"id" yaml:"id"`
	Kind       Kind              `json:"kind" yaml:"kind"`
	Groups     []string          `json:"groups,omitempty" yaml:"groups,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty" yaml:"attributes,omitempty"`
	OnBehalfOf *Principal        `json:"on_behalf_of,omitempty" yaml:"on_behalf_of,omitempty"`
}

// InGroup reports whether the principal belongs to group g.
func (p Principal) InGroup(g string) bool {
	for _, x := range p.Groups {
		if x == g {
			return true
		}
	}
	return false
}

// Matches reports whether id names this principal directly or through one of its groups.
func (p Principal) Matches(id string) bool {
	return id != "" && (p.ID == id || p.InGroup(id))
}

// Column is a column of a table with its governed tags.
type Column struct {
	Name string            `json:"name" yaml:"name"`
	Type string            `json:"type,omitempty" yaml:"type,omitempty"`
	Tags map[string]string `json:"tags,omitempty" yaml:"tags,omitempty"`
}

// Resource is a governed object with the metadata policies need.
type Resource struct {
	Name      string            `json:"name" yaml:"name"` // catalog.schema.object
	Type      string            `json:"type,omitempty" yaml:"type,omitempty"`
	DataClass string            `json:"data_class" yaml:"data_class"`
	Tags      map[string]string `json:"tags,omitempty" yaml:"tags,omitempty"`
	Owner     string            `json:"owner,omitempty" yaml:"owner,omitempty"`
	Comment   string            `json:"comment,omitempty" yaml:"comment,omitempty"`
	Columns   []Column          `json:"columns,omitempty" yaml:"columns,omitempty"`
}

// Column returns the named column, if present.
func (r Resource) Column(name string) (Column, bool) {
	for _, c := range r.Columns {
		if strings.EqualFold(c.Name, name) {
			return c, true
		}
	}
	return Column{}, false
}

// SplitName splits a three-part name into catalog, schema and object.
// Shorter names return empty trailing parts.
func SplitName(name string) (catalog, schema, object string) {
	parts := strings.SplitN(name, ".", 3)
	switch len(parts) {
	case 3:
		return parts[0], parts[1], parts[2]
	case 2:
		return parts[0], parts[1], ""
	default:
		return parts[0], "", ""
	}
}

// Ancestors returns the name itself and its parents, most specific first:
// "c.s.t" gives ["c.s.t", "c.s", "c"].
func Ancestors(name string) []string {
	var out []string
	for name != "" {
		out = append(out, name)
		i := strings.LastIndex(name, ".")
		if i < 0 {
			break
		}
		name = name[:i]
	}
	return out
}

// Ladder is the ordered list of data classes, lowest first.
type Ladder []string

// DefaultLadder is the default data class order.
var DefaultLadder = Ladder{"public", "internal", "confidential", "personal", "restricted"}

// Rank returns the position of class c, or -1 if it is unknown.
func (l Ladder) Rank(c string) int {
	for i, x := range l {
		if x == c {
			return i
		}
	}
	return -1
}

// Valid reports whether c is a known class.
func (l Ladder) Valid(c string) bool { return l.Rank(c) >= 0 }

// Check returns an error for an unknown class.
func (l Ladder) Check(c string) error {
	if !l.Valid(c) {
		return fmt.Errorf("unknown data class %q (known: %s)", c, strings.Join(l, ", "))
	}
	return nil
}
