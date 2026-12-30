// Package grants implements the full privilege set and ownership transfer
// on top of the basic grants of Unity Catalog OSS.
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

// Privileges. USE_CATALOG, USE_SCHEMA, SELECT, MODIFY and the CREATE privileges exist
// upstream; BROWSE and MANAGE are added by Ostrog.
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

// GranteeCheck validates that a typed principal reference may receive grants
// (see identity.Directory.CanReceiveGrant).
type GranteeCheck func(ref string) error

// Event is a change the audit log should record.
type Event struct {
	Action, Actor, Object, Detail string
}

// ErrForbidden is returned when the caller lacks the right to change grants or ownership.
var ErrForbidden = errors.New("forbidden")

// Store holds grants and owners. Securables are three-part names or their prefixes;
// grantees and owners are typed references such as "user:alice" or "group:staff".
type Store struct {
	mu      sync.RWMutex
	grants  map[string]map[string]map[Privilege]bool // securable -> grantee -> privileges
	owners  map[string]string                        // securable -> owner reference
	check   GranteeCheck
	onEvent func(Event)

	// changeMu keeps the changes of this process in one order; mu is held only while the
	// maps are read or written, so a slow database does not hold back decisions.
	changeMu sync.Mutex
	changes  *changes
}

// NewStore returns an empty store. check and onEvent may be nil; a nil check
// still requires well-formed typed references.
func NewStore(check GranteeCheck, onEvent func(Event)) *Store {
	if check == nil {
		check = func(ref string) error {
			_, err := model.ParseRef(ref)
			return err
		}
	}
	if onEvent == nil {
		onEvent = func(Event) {}
	}
	return &Store{grants: map[string]map[string]map[Privilege]bool{}, owners: map[string]string{}, check: check, onEvent: onEvent}
}

func checkSecurable(name string) error {
	if !model.ValidName(name, 1, 3) {
		return fmt.Errorf("invalid securable name %q", name)
	}
	return nil
}

// Owner returns the owner reference of a securable.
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
		if o := s.owners[a]; o != "" && p.Matches(o) {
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
			if privs[priv] && p.Matches(grantee) {
				return true
			}
		}
	}
	return false
}

// CanBrowse reports whether p may see the securable's metadata.
func (s *Store) CanBrowse(p model.Principal, securable string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hasLocked(p, Browse, securable) || s.hasLocked(p, Select, securable)
}

// CanRead reports whether p may read the securable's data. Policies apply on top.
func (s *Store) CanRead(p model.Principal, securable string) bool {
	return s.Has(p, Select, securable)
}

// MayManage reports whether p owns the securable (or an ancestor) or holds MANAGE on it.
func (s *Store) MayManage(p model.Principal, securable string) bool {
	return s.Has(p, Manage, securable)
}

// Grant gives priv on securable to grantee. The caller must own the securable
// (or an ancestor) or hold MANAGE on it.
func (s *Store) Grant(by model.Principal, securable, grantee string, priv Privilege) error {
	if !Valid(priv) {
		return fmt.Errorf("unknown privilege %q", priv)
	}
	if err := checkSecurable(securable); err != nil {
		return err
	}
	if err := s.check(grantee); err != nil {
		return fmt.Errorf("grantee %q: %w", grantee, err)
	}
	return s.change(by, change{Op: opGrant, Securable: securable, Grantee: grantee, Privilege: priv})
}

func (s *Store) setLocked(securable, grantee string, priv Privilege) {
	if s.grants[securable] == nil {
		s.grants[securable] = map[string]map[Privilege]bool{}
	}
	if s.grants[securable][grantee] == nil {
		s.grants[securable][grantee] = map[Privilege]bool{}
	}
	s.grants[securable][grantee][priv] = true
}

// Revoke removes priv on securable from grantee.
func (s *Store) Revoke(by model.Principal, securable, grantee string, priv Privilege) error {
	if !Valid(priv) {
		return fmt.Errorf("unknown privilege %q", priv)
	}
	return s.change(by, change{Op: opRevoke, Securable: securable, Grantee: grantee, Privilege: priv})
}

func (s *Store) unsetLocked(securable, grantee string, priv Privilege) {
	if privs := s.grants[securable][grantee]; privs != nil {
		delete(privs, priv)
		if len(privs) == 0 {
			delete(s.grants[securable], grantee)
		}
	}
}

// TransferOwnership moves ownership of securable to newOwner. The caller must
// own it, or hold MANAGE on its parent.
func (s *Store) TransferOwnership(by model.Principal, securable, newOwner string) error {
	if err := checkSecurable(securable); err != nil {
		return err
	}
	if err := s.check(newOwner); err != nil {
		return fmt.Errorf("new owner %q: %w", newOwner, err)
	}
	return s.change(by, change{Op: opOwner, Securable: securable, Grantee: newOwner})
}

// MayTransfer reports whether p may give the securable another owner: its own owner, or
// a holder of MANAGE on its parent.
func (s *Store) MayTransfer(p model.Principal, securable string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.mayTransferLocked(p, securable)
}

func (s *Store) mayTransferLocked(p model.Principal, securable string) bool {
	if old := s.owners[securable]; old != "" && p.Matches(old) {
		return true
	}
	anc := model.Ancestors(securable)
	return len(anc) > 1 && s.hasLocked(p, Manage, anc[1])
}

// Securables lists every name that has an owner or a grant of its own, sorted.
func (s *Store) Securables() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := map[string]bool{}
	for n, o := range s.owners {
		if o != "" {
			seen[n] = true
		}
	}
	for n, g := range s.grants {
		if len(g) > 0 {
			seen[n] = true
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// AssignOwner records and stores the owner of a securable that by has just made, such as a
// new schema. The caller has decided that this is right: no privilege is checked here,
// and a securable that already has an owner keeps it.
func (s *Store) AssignOwner(by model.Principal, securable, owner string) error {
	if err := checkSecurable(securable); err != nil {
		return err
	}
	if err := s.check(owner); err != nil {
		return fmt.Errorf("owner %q: %w", owner, err)
	}
	return s.change(by, change{Op: opOwner, Securable: securable, Grantee: owner, fresh: true})
}

// AdoptOwner records the owner of a securable that came into being at run time, such as
// an uploaded file whose uploader owns it. The caller has decided that this is right:
// no privilege is checked here, and a securable that already has an owner keeps it.
func (s *Store) AdoptOwner(securable, owner string) error {
	if err := checkSecurable(securable); err != nil {
		return err
	}
	if err := s.check(owner); err != nil {
		return fmt.Errorf("owner %q: %w", owner, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.owners[securable] == "" {
		s.owners[securable] = owner
	}
	return nil
}

// ForgetOwner undoes AdoptOwner for a securable that no longer exists, if owner is
// still its owner.
func (s *Store) ForgetOwner(securable, owner string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.owners[securable] == owner {
		delete(s.owners, securable)
	}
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

// SeedGrant is one grant in a seed file.
type SeedGrant struct {
	Securable  string      `json:"securable" yaml:"securable"`
	Grantee    string      `json:"grantee" yaml:"grantee"`
	Privileges []Privilege `json:"privileges" yaml:"privileges"`
}

// Seed is grants-as-code: owners and grants loaded from configuration at startup.
type Seed struct {
	Owners map[string]string `json:"owners" yaml:"owners"`
	Grants []SeedGrant       `json:"grants" yaml:"grants"`
}

// Load applies a seed, all of it or none of it. Names, grantees, owners and privileges
// are checked; manage rights are not, because the seed is reviewed as code before it
// is deployed.
func (s *Store) Load(seed Seed) error {
	for sec, o := range seed.Owners {
		if err := checkSecurable(sec); err != nil {
			return err
		}
		if err := s.check(o); err != nil {
			return fmt.Errorf("owner %q of %s: %w", o, sec, err)
		}
	}
	for _, g := range seed.Grants {
		if err := checkSecurable(g.Securable); err != nil {
			return err
		}
		if err := s.check(g.Grantee); err != nil {
			return fmt.Errorf("grantee %q: %w", g.Grantee, err)
		}
		if len(g.Privileges) == 0 {
			return fmt.Errorf("grant on %s to %s lists no privileges", g.Securable, g.Grantee)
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
		for _, p := range g.Privileges {
			s.setLocked(g.Securable, g.Grantee, p)
		}
	}
	return nil
}
