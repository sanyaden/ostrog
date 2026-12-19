// Package connectors registers every data source with an owner, data class,
// retention and legal basis (spec: connector-registry).
package connectors

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sanyaden/ostrog/internal/identity"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/tags"
)

// Spec describes one connector.
type Spec struct {
	ID               string `json:"id" yaml:"id"`
	Owner            string `json:"owner" yaml:"owner"`
	ServicePrincipal string `json:"service_principal" yaml:"service_principal"`
	Source           string `json:"source" yaml:"source"`
	TargetCatalog    string `json:"target_catalog" yaml:"target_catalog"`
	TargetSchema     string `json:"target_schema" yaml:"target_schema"`
	DataClass        string `json:"data_class" yaml:"data_class"`
	RetentionDays    int    `json:"retention_days" yaml:"retention_days"`
	LegalBasis       string `json:"legal_basis" yaml:"legal_basis"`
}

// Target returns catalog.schema.
func (s Spec) Target() string { return s.TargetCatalog + "." + s.TargetSchema }

// Item is one stored unit of connector data (a file, a partition, a message batch).
type Item struct {
	Object    string
	Key       string
	CreatedAt time.Time
}

// Store lets the registry find and delete connector data for retention.
type Store interface {
	List(ctx context.Context, object string) ([]Item, error)
	Delete(ctx context.Context, item Item) error
}

// Event is a change the audit log should record.
type Event struct{ Action, Actor, Object, Detail string }

// Registry holds connector specs.
type Registry struct {
	mu      sync.RWMutex
	specs   map[string]Spec
	objects map[string][]string // connector -> objects it registered
	dir     *identity.Directory
	objs    *tags.Registry
	onEvent func(Event)
}

// ErrUnregistered is returned for a connector without a spec.
var ErrUnregistered = errors.New("connector has no registered spec")

// NewRegistry returns an empty registry.
func NewRegistry(dir *identity.Directory, objs *tags.Registry, onEvent func(Event)) *Registry {
	if onEvent == nil {
		onEvent = func(Event) {}
	}
	return &Registry{specs: map[string]Spec{}, objects: map[string][]string{}, dir: dir, objs: objs, onEvent: onEvent}
}

// Register validates and stores a spec.
func (r *Registry) Register(s Spec) error {
	var missing []string
	for name, v := range map[string]string{"id": s.ID, "owner": s.Owner, "service_principal": s.ServicePrincipal, "source": s.Source,
		"target_catalog": s.TargetCatalog, "target_schema": s.TargetSchema, "data_class": s.DataClass, "legal_basis": s.LegalBasis} {
		if strings.TrimSpace(v) == "" {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		return fmt.Errorf("connector spec is missing: %s", strings.Join(missing, ", "))
	}
	if s.RetentionDays <= 0 {
		return errors.New("retention_days must be positive")
	}
	if !model.ValidID(s.ID) {
		return fmt.Errorf("connector id %q is invalid", s.ID)
	}
	if !model.ValidName(s.Target(), 2, 2) {
		return fmt.Errorf("target %q must be catalog.schema", s.Target())
	}
	l := r.objs.Classes()
	if err := l.Check(s.DataClass); err != nil {
		return err
	}
	if limit := r.objs.SchemaMax(s.Target()); limit != "" && l.Rank(s.DataClass) > l.Rank(limit) {
		return fmt.Errorf("data class %s is above the limit %s of %s", s.DataClass, limit, s.Target())
	}
	if !r.dir.IsActiveUser(s.Owner) {
		return fmt.Errorf("owner %q is not an active user", s.Owner)
	}
	if err := r.dir.CanReceiveGrant(model.PrefixSP + s.ServicePrincipal); err != nil {
		return fmt.Errorf("service principal %q: %w", s.ServicePrincipal, err)
	}
	r.mu.Lock()
	r.specs[s.ID] = s
	r.mu.Unlock()
	r.onEvent(Event{Action: "connector.register", Actor: model.PrefixUser + s.Owner, Object: s.ID, Detail: s.Source + " -> " + s.Target() + " (" + s.DataClass + ")"})
	return nil
}

// Specs returns every registered spec, sorted by id.
func (r *Registry) Specs() []Spec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Spec, 0, len(r.specs))
	for _, s := range r.specs {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Objects returns the objects a connector has registered.
func (r *Registry) Objects(id string) []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]string(nil), r.objects[id]...)
}

// Spec returns a registered spec.
func (r *Registry) Spec(id string) (Spec, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.specs[id]
	return s, ok
}

// AuthorizeWrite checks that caller may write as connector id. Writes from
// unregistered connectors, or from another principal, are rejected.
func (r *Registry) AuthorizeWrite(caller model.Principal, id string) (Spec, error) {
	object := id
	if !model.ValidID(id) {
		object = "(invalid id)"
	}
	s, ok := r.Spec(id)
	if !ok {
		r.onEvent(Event{Action: "connector.write_rejected", Actor: caller.Ref(), Object: object, Detail: "no spec"})
		return Spec{}, ErrUnregistered
	}
	if caller.Kind != model.KindServicePrincipal || caller.ID != s.ServicePrincipal || caller.OnBehalfOf != nil {
		r.onEvent(Event{Action: "connector.write_rejected", Actor: caller.Ref(), Object: object, Detail: "wrong principal"})
		return Spec{}, fmt.Errorf("connector %s writes only as %s", id, s.ServicePrincipal)
	}
	return s, nil
}

// RegisterObject records a table or volume the connector created, with the
// connector's class and owner. The object must be in the connector's target schema.
func (r *Registry) RegisterObject(caller model.Principal, id, name string, columns []model.Column) (model.Resource, error) {
	s, err := r.AuthorizeWrite(caller, id)
	if err != nil {
		return model.Resource{}, err
	}
	c, sc, obj := model.SplitName(name)
	if !model.ValidName(name, 3, 3) || c+"."+sc != s.Target() || obj == "" {
		return model.Resource{}, fmt.Errorf("%s is outside the connector's target %s", name, s.Target())
	}
	res, err := r.objs.Register(model.Resource{Name: name, DataClass: s.DataClass, Owner: model.PrefixUser + s.Owner, Columns: columns,
		Comment: "written by connector " + s.ID + " from " + s.Source})
	if err != nil {
		return model.Resource{}, err
	}
	r.mu.Lock()
	r.objects[id] = appendUnique(r.objects[id], name)
	r.mu.Unlock()
	return res, nil
}

func appendUnique(xs []string, x string) []string {
	for _, y := range xs {
		if y == x {
			return xs
		}
	}
	return append(xs, x)
}

// SweepResult reports one retention run.
type SweepResult struct {
	Deleted int
	Errors  []error
}

// Sweep deletes connector data older than each connector's retention period.
// Every deletion is reported for audit; a failure is collected and the sweep goes on.
func (r *Registry) Sweep(ctx context.Context, store Store, now time.Time) SweepResult {
	var res SweepResult
	r.mu.RLock()
	type job struct {
		spec Spec
		objs []string
	}
	var jobs []job
	for id, s := range r.specs {
		jobs = append(jobs, job{s, append([]string(nil), r.objects[id]...)})
	}
	r.mu.RUnlock()
	sort.Slice(jobs, func(i, j int) bool { return jobs[i].spec.ID < jobs[j].spec.ID })
	for _, j := range jobs {
		cutoff := now.Add(-time.Duration(j.spec.RetentionDays) * 24 * time.Hour)
		for _, obj := range j.objs {
			items, err := store.List(ctx, obj)
			if err != nil {
				res.Errors = append(res.Errors, err)
				continue
			}
			for _, it := range items {
				if !it.CreatedAt.Before(cutoff) {
					continue
				}
				if err := store.Delete(ctx, it); err != nil {
					res.Errors = append(res.Errors, err)
					continue
				}
				res.Deleted++
				r.onEvent(Event{Action: "connector.retention_delete", Actor: "ostrog-retention", Object: obj,
					Detail: fmt.Sprintf("%s created %s, retention %dd", it.Key, it.CreatedAt.Format(time.RFC3339), j.spec.RetentionDays)})
			}
		}
	}
	return res
}
