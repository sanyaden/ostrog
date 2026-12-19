// Package grants implements the full privilege set and ownership transfer
// on top of the basic grants of Unity Catalog OSS (spec: privileges-parity).
package grants

import (
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/sanyaden/ostrog/internal/model"
)

// Privilege is a grantable right.
type Privilege string

const (
	UseCatalog     Privilege = "USE_CATALOG"
	UseSchema      Privilege = "USE_SCHEMA"
	Browse         Privilege = "BROWSE"
	Select         Privilege = "SELECT"
	Modify         Privilege = "MODIFY"
	CreateSchema   Privilege = "CREATE_SCHEMA"
	CreateTable    Privilege = "CREATE_TABLE"
	CreateVolume   Privilege = "CREATE_VOLUME"
	CreateFunction Privilege = "CREATE_FUNCTION"
	CreateModel    Privilege = "CREATE_MODEL"
	Manage         Privilege = "MANAGE"
)

// All lists every known privilege.
var All = []Privilege{UseCatalog, UseSchema, Browse, Select, Modify, CreateSchema, CreateTable, CreateVolume, CreateFunction, CreateModel, Manage}

// Valid reports whether p is a known privilege.
func Valid(p Privilege) bool {
	for _, x := range All {
		if x == p {
			return true
		}
	}
	return false
}

// GranteeCheck validates that a principal id may receive grants (see identity.Directory.CanReceiveGrant).
type GranteeCheck func(id string) error

// Event is a change the audit log should record.
type Event struct {
	Action, Actor, Object, Detail string
}

// ErrForbidden is returned when the caller lacks the right to change grants or ownership.
var ErrForbidden = errors.New("forbidden")

// Store holds grants and owners. Securables are three-part names or their prefixes.
type Store struct {
	mu      sync.RWMutex
	grants  map[string]map[string]map[Privilege]bool // securable -> grantee -> privileges
	owners  map[string]string                        // securable -> owner id
	check   GranteeCheck
	onEvent func(Event)
}

// NewStore returns an empty store. check and onEvent may be nil.
func NewStore(check GranteeCheck, onEvent func(Event)) *Store {
	if check == nil {
		check = func(string) error { return nil }
	}
	if onEvent == nil {
		onEvent = func(Event) {}
	}
	return &Store{grants: map[string]map[string]map[Privilege]bool{}, owners: map[string]string{}, check: check, onEvent: onEvent}
}

// SetOwner records the owner of a securable at creation time.
func (s *Store) SetOwner(securable, owner string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.owners[securable] = owner
}

// Owner returns the owner of a securable.
func (s *Store) Owner(securable string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.owners[securable]
}

// IsOwner reports whether p owns the securable or one of its ancestors.
func (s *Store) IsOwner(p model.Principal, securable string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.isOwnerLocked(p, securable)
}

func (s *Store) isOwnerLocked(p model.Principal, securable string) bool {
	for _, a := range model.Ancestors(securable) {
		if p.Matches(s.owners[a]) {
			return true
		}
	}
	return false
}

// Has reports whether p holds priv on securable, directly, through a group,
// through an ancestor, or as owner.
func (s *Store) Has(p model.Principal, priv Privilege, securable string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hasLocked(p, priv, securable)
}

func (s *Store) hasLocked(p model.Principal, priv Privilege, securable string) bool {
	if s.isOwnerLocked(p, securable) {
		return true
	}
	for _, a := range model.Ancestors(securable) {
		for grantee, privs := range s.grants[a] {
			if p.Matches(grantee) && privs[priv] {
				return true
			}
		}
	}
	return false
}

// CanBrowse reports whether p may see the securable's metadata.
func (s *Store) CanBrowse(p model.Principal, securable string) bool {
	return s.Has(p, Browse, securable) || s.Has(p, Select, securable)
}

// CanRead reports whether p may read the securable's data. Policies apply on top.
func (s *Store) CanRead(p model.Principal, securable string) bool {
	return s.Has(p, Select, securable)
}

func (s *Store) mayManageLocked(by model.Principal, securable string) bool {
	if s.isOwnerLocked(by, securable) {
		return true
	}
	for _, a := range model.Ancestors(securable) {
		for grantee, privs := range s.grants[a] {
			if by.Matches(grantee) && privs[Manage] {
				return true
			}
		}
	}
	return false
}

// Grant gives priv on securable to grantee. The caller must own the securable
// (or an ancestor) or hold MANAGE on it.
func (s *Store) Grant(by model.Principal, securable, grantee string, priv Privilege) error {
	if !Valid(priv) {
		return fmt.Errorf("unknown privilege %q", priv)
	}
	if err := s.check(grantee); err != nil {
		return fmt.Errorf("grantee %q: %w", grantee, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.mayManageLocked(by, securable) {
		return ErrForbidden
	}
	if s.grants[securable] == nil {
		s.grants[securable] = map[string]map[Privilege]bool{}
	}
	if s.grants[securable][grantee] == nil {
		s.grants[securable][grantee] = map[Privilege]bool{}
	}
	s.grants[securable][grantee][priv] = true
	s.onEvent(Event{Action: "grant.create", Actor: by.ID, Object: securable, Detail: grantee + " " + string(priv)})
	return nil
}

// Revoke removes priv on securable from grantee.
func (s *Store) Revoke(by model.Principal, securable, grantee string, priv Privilege) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.mayManageLocked(by, securable) {
		return ErrForbidden
	}
	delete(s.grants[securable][grantee], priv)
	s.onEvent(Event{Action: "grant.revoke", Actor: by.ID, Object: securable, Detail: grantee + " " + string(priv)})
	return nil
}

// TransferOwnership moves ownership of securable to newOwner. The caller must
// own it, or hold MANAGE on its parent.
func (s *Store) TransferOwnership(by model.Principal, securable, newOwner string) error {
	if err := s.check(newOwner); err != nil {
		return fmt.Errorf("new owner %q: %w", newOwner, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	allowed := by.Matches(s.owners[securable])
	if !allowed {
		anc := model.Ancestors(securable)
		if len(anc) > 1 && s.mayManageLocked(by, anc[1]) {
			allowed = true
		}
	}
	if !allowed {
		return ErrForbidden
	}
	old := s.owners[securable]
	s.owners[securable] = newOwner
	s.onEvent(Event{Action: "ownership.transfer", Actor: by.ID, Object: securable, Detail: old + " -> " + newOwner})
	return nil
}

// Grants lists grantee -> privileges on one securable, sorted.
func (s *Store) Grants(securable string) map[string][]Privilege {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string][]Privilege{}
	for g, privs := range s.grants[securable] {
		for p, ok := range privs {
			if ok {
				out[g] = append(out[g], p)
			}
		}
		sort.Slice(out[g], func(i, j int) bool { return out[g][i] < out[g][j] })
	}
	return out
}

// Seed is grants-as-code: owners and grants loaded from configuration at startup.
type Seed struct {
	Owners map[string]string `json:"owners" yaml:"owners"`
	Grants []struct {
		Securable  string      `json:"securable" yaml:"securable"`
		Grantee    string      `json:"grantee" yaml:"grantee"`
		Privileges []Privilege `json:"privileges" yaml:"privileges"`
	} `json:"grants" yaml:"grants"`
}

// Load applies a seed. Grantees are still checked; manage rights are not, because the
// seed is reviewed as code before it is deployed.
func (s *Store) Load(seed Seed) error {
	for _, g := range seed.Grants {
		if err := s.check(g.Grantee); err != nil {
			return fmt.Errorf("grantee %q: %w", g.Grantee, err)
		}
		for _, p := range g.Privileges {
			if !Valid(p) {
				return fmt.Errorf("unknown privilege %q", p)
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for sec, o := range seed.Owners {
		s.owners[sec] = o
	}
	for _, g := range seed.Grants {
		if s.grants[g.Securable] == nil {
			s.grants[g.Securable] = map[string]map[Privilege]bool{}
		}
		if s.grants[g.Securable][g.Grantee] == nil {
			s.grants[g.Securable][g.Grantee] = map[Privilege]bool{}
		}
		for _, p := range g.Privileges {
			s.grants[g.Securable][g.Grantee][p] = true
		}
	}
	return nil
}
