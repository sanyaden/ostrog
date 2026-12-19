// Package identity keeps users, groups and service principals in sync with
// the organisation's identity provider (spec: identity-sync).
package identity

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/sanyaden/ostrog/internal/model"
)

// SnapshotUser is one user as the identity provider reports it.
type SnapshotUser struct {
	ID         string            `json:"id" yaml:"id"`
	Email      string            `json:"email,omitempty" yaml:"email,omitempty"`
	Active     bool              `json:"active" yaml:"active"`
	Groups     []string          `json:"groups,omitempty" yaml:"groups,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty" yaml:"attributes,omitempty"`
}

// Snapshot is the full state of the identity provider at one moment.
type Snapshot struct {
	Users []SnapshotUser `json:"users" yaml:"users"`
}

// Provider reads a snapshot from an identity provider (SCIM, directory API, file).
type Provider interface {
	Snapshot(ctx context.Context) (Snapshot, error)
}

// Event is something identity sync wants written to the audit log.
type Event struct {
	Action string
	Object string
	Detail string
}

// SyncResult records one sync run.
type SyncResult struct {
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Created  int       `json:"created"`
	Updated  int       `json:"updated"`
	Removed  int       `json:"removed"`
	Failed   bool      `json:"failed"`
	Error    string    `json:"error,omitempty"`
}

type user struct {
	SnapshotUser
}

// ServicePrincipal is a non-human caller (an agent or a connector).
type ServicePrincipal struct {
	ID        string   `json:"id" yaml:"id"`
	Owner     string   `json:"owner" yaml:"owner"`
	Groups    []string `json:"groups,omitempty" yaml:"groups,omitempty"`
	Suspended bool     `json:"suspended" yaml:"suspended"`
}

// Directory is the in-memory view of principals. It is safe for concurrent use.
type Directory struct {
	mu      sync.RWMutex
	users   map[string]*user
	sps     map[string]*ServicePrincipal
	tokens  map[string]string // token -> principal id
	onEvent func(Event)
	runs    []SyncResult
	now     func() time.Time
}

// NewDirectory returns an empty directory. onEvent may be nil.
func NewDirectory(onEvent func(Event)) *Directory {
	if onEvent == nil {
		onEvent = func(Event) {}
	}
	return &Directory{
		users:   map[string]*user{},
		sps:     map[string]*ServicePrincipal{},
		tokens:  map[string]string{},
		onEvent: onEvent,
		now:     time.Now,
	}
}

// Sync applies a provider snapshot. Users missing from the snapshot are treated as removed.
// If the provider fails, nothing changes and a failed run is recorded.
func (d *Directory) Sync(ctx context.Context, p Provider) SyncResult {
	res := SyncResult{Started: d.now()}
	snap, err := p.Snapshot(ctx)
	if err != nil {
		res.Failed, res.Error, res.Finished = true, err.Error(), d.now()
		d.mu.Lock()
		d.runs = append(d.runs, res)
		d.mu.Unlock()
		d.onEvent(Event{Action: "identity.sync_failed", Detail: err.Error()})
		return res
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	seen := map[string]bool{}
	for _, su := range snap.Users {
		if su.ID == "" {
			continue
		}
		seen[su.ID] = true
		if u, ok := d.users[su.ID]; ok {
			wasActive := u.Active
			u.SnapshotUser = su
			res.Updated++
			if wasActive && !su.Active {
				d.deactivateLocked(su.ID)
			}
		} else {
			d.users[su.ID] = &user{SnapshotUser: su}
			res.Created++
		}
	}
	for id, u := range d.users {
		if !seen[id] && u.Active {
			u.Active = false
			res.Removed++
			d.deactivateLocked(id)
		}
	}
	res.Finished = d.now()
	d.runs = append(d.runs, res)
	return res
}

// deactivateLocked revokes tokens and suspends service principals owned by the user.
func (d *Directory) deactivateLocked(id string) {
	for tok, pid := range d.tokens {
		if pid == id {
			delete(d.tokens, tok)
		}
	}
	d.onEvent(Event{Action: "identity.user_disabled", Object: id})
	for _, sp := range d.sps {
		if sp.Owner == id && !sp.Suspended {
			sp.Suspended = true
			for tok, pid := range d.tokens {
				if pid == sp.ID {
					delete(d.tokens, tok)
				}
			}
			d.onEvent(Event{Action: "identity.service_principal_suspended", Object: sp.ID, Detail: "owner " + id + " disabled"})
		}
	}
}

// Runs returns the recorded sync runs, oldest first.
func (d *Directory) Runs() []SyncResult {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return append([]SyncResult(nil), d.runs...)
}

// ErrNoOwner is returned for a service principal without an active owner.
var ErrNoOwner = errors.New("service principal has no active owner")

// RegisterServicePrincipal adds or updates a service principal. The owner must be an active user.
func (d *Directory) RegisterServicePrincipal(sp ServicePrincipal) error {
	if sp.ID == "" {
		return errors.New("service principal id is required")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, clash := d.users[sp.ID]; clash {
		return fmt.Errorf("id %q is already a user", sp.ID)
	}
	if sp.Owner != "" {
		if u, ok := d.users[sp.Owner]; !ok || !u.Active {
			return fmt.Errorf("%w: owner %q is not an active user", ErrNoOwner, sp.Owner)
		}
	}
	cp := sp
	d.sps[sp.ID] = &cp
	return nil
}

// CanReceiveGrant returns nil if principal id may be granted privileges.
// Users must be active; service principals must have an active owner and not be suspended.
// Ids the directory does not know are treated as groups and accepted.
func (d *Directory) CanReceiveGrant(id string) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if u, ok := d.users[id]; ok {
		if !u.Active {
			return fmt.Errorf("user %q is not active", id)
		}
		return nil
	}
	if sp, ok := d.sps[id]; ok {
		if sp.Owner == "" {
			return ErrNoOwner
		}
		if o, ok := d.users[sp.Owner]; !ok || !o.Active {
			return ErrNoOwner
		}
		if sp.Suspended {
			return fmt.Errorf("service principal %q is suspended", id)
		}
		return nil
	}
	return nil
}

// IsActiveUser reports whether id is an active user.
func (d *Directory) IsActiveUser(id string) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	u, ok := d.users[id]
	return ok && u.Active
}

// ServicePrincipal returns a copy of the named service principal.
func (d *Directory) ServicePrincipal(id string) (ServicePrincipal, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	sp, ok := d.sps[id]
	if !ok {
		return ServicePrincipal{}, false
	}
	return *sp, true
}

// Principal resolves an active user or a usable service principal.
func (d *Directory) Principal(id string) (model.Principal, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if u, ok := d.users[id]; ok {
		if !u.Active {
			return model.Principal{}, fmt.Errorf("user %q is not active", id)
		}
		groups := append([]string(nil), u.Groups...)
		sort.Strings(groups)
		attrs := map[string]string{}
		for k, v := range u.Attributes {
			attrs[k] = v
		}
		return model.Principal{ID: id, Kind: model.KindUser, Groups: groups, Attributes: attrs}, nil
	}
	if sp, ok := d.sps[id]; ok {
		if sp.Suspended {
			return model.Principal{}, fmt.Errorf("service principal %q is suspended", id)
		}
		if o, ok := d.users[sp.Owner]; !ok || !o.Active {
			return model.Principal{}, fmt.Errorf("%w: %q", ErrNoOwner, id)
		}
		return model.Principal{ID: id, Kind: model.KindServicePrincipal, Groups: append([]string(nil), sp.Groups...)}, nil
	}
	return model.Principal{}, fmt.Errorf("unknown principal %q", id)
}

// IssueToken issues an opaque bearer token for an active principal.
func (d *Directory) IssueToken(id string) (string, error) {
	if _, err := d.Principal(id); err != nil {
		return "", err
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(b)
	d.mu.Lock()
	d.tokens[tok] = id
	d.mu.Unlock()
	return tok, nil
}

// Authenticate resolves a token to its principal.
func (d *Directory) Authenticate(token string) (model.Principal, error) {
	d.mu.RLock()
	id, ok := d.tokens[token]
	d.mu.RUnlock()
	if !ok {
		return model.Principal{}, errors.New("invalid or revoked token")
	}
	return d.Principal(id)
}

// StaticProvider serves a fixed snapshot, for files and tests.
type StaticProvider struct {
	Snap Snapshot
	Err  error
}

// Snapshot implements Provider.
func (s StaticProvider) Snapshot(context.Context) (Snapshot, error) { return s.Snap, s.Err }
