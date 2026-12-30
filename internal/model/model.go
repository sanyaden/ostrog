// Package model holds the types shared by every Ostrog service.
package model

import (
	"fmt"
	"regexp"
	"strings"
)

// Kind is the kind of a principal.
type Kind string

// Principal kinds.
const (
	KindUser             Kind = "user"
	KindGroup            Kind = "group"
	KindServicePrincipal Kind = "service_principal"
)

// Reference prefixes. Grants, owners and policy exemptions name principals as
// "user:ID", "group:ID" or "sp:ID", so a group can never be mistaken for a user
// that happens to carry the same name.
const (
	PrefixUser  = "user:"
	PrefixGroup = "group:"
	PrefixSP    = "sp:"
)

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+\-]{0,127}$`)

// ValidID reports whether id is an acceptable principal or group identifier.
// Identifiers end up in audit records, HTTP headers and SQL literals, so the
// alphabet is deliberately small.
func ValidID(id string) bool { return idPattern.MatchString(id) }

// Ref is a typed reference to a user, a group or a service principal.
type Ref struct {
	Kind Kind
	ID   string
}

// ParseRef parses "user:ID", "group:ID" or "sp:ID".
func ParseRef(s string) (Ref, error) {
	var r Ref
	switch {
	case strings.HasPrefix(s, PrefixUser):
		r = Ref{KindUser, strings.TrimPrefix(s, PrefixUser)}
	case strings.HasPrefix(s, PrefixGroup):
		r = Ref{KindGroup, strings.TrimPrefix(s, PrefixGroup)}
	case strings.HasPrefix(s, PrefixSP):
		r = Ref{KindServicePrincipal, strings.TrimPrefix(s, PrefixSP)}
	default:
		return Ref{}, fmt.Errorf("principal reference %q must start with user:, group: or sp: prefix", s)
	}
	if !ValidID(r.ID) {
		return Ref{}, fmt.Errorf("principal reference %q has an invalid id", s)
	}
	return r, nil
}

// String formats the reference the way ParseRef reads it.
func (r Ref) String() string {
	switch r.Kind {
	case KindUser:
		return PrefixUser + r.ID
	case KindGroup:
		return PrefixGroup + r.ID
	case KindServicePrincipal:
		return PrefixSP + r.ID
	}
	return ""
}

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

// Ref returns the typed reference of the principal itself.
func (p Principal) Ref() string { return Ref{Kind: p.Kind, ID: p.ID}.String() }

// InGroup reports whether the principal belongs to group g.
func (p Principal) InGroup(g string) bool {
	for _, x := range p.Groups {
		if x == g {
			return true
		}
	}
	return false
}

// Matches reports whether the typed reference ref names this principal directly
// or one of its groups. A malformed reference matches nobody.
func (p Principal) Matches(ref string) bool {
	r, err := ParseRef(ref)
	if err != nil {
		return false
	}
	if r.Kind == KindGroup {
		return p.InGroup(r.ID)
	}
	return p.Kind == r.Kind && p.ID == r.ID
}

// Column is a column of a table with its governed tags.
type Column struct {
	Name string            `json:"name" yaml:"name"`
	Type string            `json:"type,omitempty" yaml:"type,omitempty"`
	Tags map[string]string `json:"tags,omitempty" yaml:"tags,omitempty"`
	// Comment describes the column for people.
	Comment string `json:"comment,omitempty" yaml:"comment,omitempty"`
}

// Resource is a governed object with the metadata policies need.
type Resource struct {
	Name string `json:"name" yaml:"name"` // catalog.schema.object
	Type string `json:"type,omitempty" yaml:"type,omitempty"`
	// Format says more about a file: "data", "document", "image" and so on.
	Format    string            `json:"format,omitempty" yaml:"format,omitempty"`
	DataClass string            `json:"data_class" yaml:"data_class"`
	Tags      map[string]string `json:"tags,omitempty" yaml:"tags,omitempty"`
	Owner     string            `json:"owner,omitempty" yaml:"owner,omitempty"` // typed reference
	Comment   string            `json:"comment,omitempty" yaml:"comment,omitempty"`
	Columns   []Column          `json:"columns,omitempty" yaml:"columns,omitempty"`
}

// Column returns the named column, if present. Column names compare without case,
// as they do in the query engines.
func (r Resource) Column(name string) (Column, bool) {
	for _, c := range r.Columns {
		if strings.EqualFold(c.Name, name) {
			return c, true
		}
	}
	return Column{}, false
}

// Clone returns a deep copy, so callers can never change stored metadata through
// a shared map or slice.
func (r Resource) Clone() Resource {
	out := r
	out.Tags = cloneMap(r.Tags)
	if r.Columns != nil {
		out.Columns = make([]Column, len(r.Columns))
		for i, c := range r.Columns {
			c.Tags = cloneMap(c.Tags)
			out.Columns[i] = c
		}
	}
	return out
}

func cloneMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

var namePart = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_\-]{0,254}$`)

// ValidName reports whether name is a securable name with the given number of
// dot-separated parts (1 to 3). Parts are limited to letters, digits, underscore
// and hyphen; anything else is rejected, so a name can be compared byte for byte.
func ValidName(name string, minParts, maxParts int) bool {
	parts := strings.Split(name, ".")
	if len(parts) < minParts || len(parts) > maxParts {
		return false
	}
	for _, p := range parts {
		if !namePart.MatchString(p) {
			return false
		}
	}
	return true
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

// Validate checks that the ladder is usable: at least one class, valid names, no duplicates.
func (l Ladder) Validate() error {
	if len(l) == 0 {
		return fmt.Errorf("at least one data class is required")
	}
	seen := map[string]bool{}
	for _, c := range l {
		if !namePart.MatchString(c) {
			return fmt.Errorf("invalid data class name %q", c)
		}
		if seen[c] {
			return fmt.Errorf("data class %q is listed twice", c)
		}
		seen[c] = true
	}
	return nil
}
