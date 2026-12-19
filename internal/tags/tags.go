// Package tags keeps governed tags and mandatory data classes for every object
// (spec: governed-tags).
package tags

import (
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/sanyaden/ostrog/internal/model"
)

// TagDef defines one governed tag.
type TagDef struct {
	Key         string   `json:"key" yaml:"key"`
	Values      []string `json:"values" yaml:"values"`
	Description string   `json:"description,omitempty" yaml:"description,omitempty"`
	Owner       string   `json:"owner,omitempty" yaml:"owner,omitempty"`
}

// Config is the tag dictionary and class settings, loaded from YAML.
type Config struct {
	Classes        model.Ladder      `json:"classes" yaml:"classes"`
	SecurityGroup  string            `json:"security_group" yaml:"security_group"`
	Tags           []TagDef          `json:"tags" yaml:"tags"`
	SchemaDefaults map[string]string `json:"schema_defaults,omitempty" yaml:"schema_defaults,omitempty"` // catalog.schema -> default class
	SchemaMax      map[string]string `json:"schema_max,omitempty" yaml:"schema_max,omitempty"`           // catalog.schema -> highest class allowed
}

// Event is a change the audit log should record.
type Event struct{ Action, Actor, Object, Detail string }

// Review is a pending request to lower a data class.
type Review struct {
	ID        int    `json:"id"`
	Object    string `json:"object"`
	From      string `json:"from"`
	To        string `json:"to"`
	Requester string `json:"requester"`
}

// Registry holds object metadata. It is safe for concurrent use.
type Registry struct {
	mu      sync.RWMutex
	cfg     Config
	dict    map[string]map[string]bool
	objects map[string]*model.Resource
	reviews map[int]Review
	nextID  int
	onEvent func(Event)
}

// ErrNoClass is returned when an object is registered without a data class.
var ErrNoClass = errors.New("data class is required")

// NewRegistry validates cfg and returns an empty registry.
func NewRegistry(cfg Config, onEvent func(Event)) (*Registry, error) {
	if len(cfg.Classes) == 0 {
		cfg.Classes = model.DefaultLadder
	}
	if cfg.SecurityGroup == "" {
		cfg.SecurityGroup = "security"
	}
	if onEvent == nil {
		onEvent = func(Event) {}
	}
	dict := map[string]map[string]bool{}
	for _, t := range cfg.Tags {
		if t.Key == "" || len(t.Values) == 0 {
			return nil, fmt.Errorf("tag %q needs a key and at least one value", t.Key)
		}
		if dict[t.Key] != nil {
			return nil, fmt.Errorf("tag %q defined twice", t.Key)
		}
		dict[t.Key] = map[string]bool{}
		for _, v := range t.Values {
			dict[t.Key][v] = true
		}
	}
	for s, c := range cfg.SchemaDefaults {
		if err := cfg.Classes.Check(c); err != nil {
			return nil, fmt.Errorf("schema default for %s: %w", s, err)
		}
	}
	for s, c := range cfg.SchemaMax {
		if err := cfg.Classes.Check(c); err != nil {
			return nil, fmt.Errorf("schema max for %s: %w", s, err)
		}
	}
	return &Registry{cfg: cfg, dict: dict, objects: map[string]*model.Resource{}, reviews: map[int]Review{}, nextID: 1, onEvent: onEvent}, nil
}

// Classes returns the class ladder.
func (r *Registry) Classes() model.Ladder { return r.cfg.Classes }

// SecurityGroup returns the name of the security group.
func (r *Registry) SecurityGroup() string { return r.cfg.SecurityGroup }

// SchemaMax returns the highest class allowed in a schema, or "" if unlimited.
func (r *Registry) SchemaMax(schema string) string { return r.cfg.SchemaMax[schema] }

// ValidateTags checks tags against the dictionary. Keys outside the dictionary are rejected.
func (r *Registry) ValidateTags(t map[string]string) error {
	for k, v := range t {
		vals, ok := r.dict[k]
		if !ok {
			return fmt.Errorf("tag %q is not in the governed dictionary", k)
		}
		if !vals[v] {
			return fmt.Errorf("value %q is not allowed for tag %q", v, k)
		}
	}
	return nil
}

// Register adds or replaces an object. If the class is empty, the schema default applies;
// with no default, registration is rejected.
func (r *Registry) Register(res model.Resource) (model.Resource, error) {
	if res.Name == "" {
		return model.Resource{}, errors.New("object name is required")
	}
	if res.DataClass == "" {
		c, s, _ := model.SplitName(res.Name)
		res.DataClass = r.cfg.SchemaDefaults[c+"."+s]
	}
	if res.DataClass == "" {
		return model.Resource{}, ErrNoClass
	}
	if err := r.cfg.Classes.Check(res.DataClass); err != nil {
		return model.Resource{}, err
	}
	if err := r.ValidateTags(res.Tags); err != nil {
		return model.Resource{}, err
	}
	for _, col := range res.Columns {
		if err := r.ValidateTags(col.Tags); err != nil {
			return model.Resource{}, fmt.Errorf("column %s: %w", col.Name, err)
		}
	}
	cp := res
	r.mu.Lock()
	r.objects[res.Name] = &cp
	r.mu.Unlock()
	r.onEvent(Event{Action: "object.register", Object: res.Name, Detail: "class " + res.DataClass})
	return cp, nil
}

// Get returns an object's metadata.
func (r *Registry) Get(name string) (model.Resource, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	o, ok := r.objects[name]
	if !ok {
		return model.Resource{}, false
	}
	return *o, true
}

// List returns every registered object, sorted by name.
func (r *Registry) List() []model.Resource {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]model.Resource, 0, len(r.objects))
	for _, o := range r.objects {
		out = append(out, *o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// SetClass changes an object's class. Raising applies at once. Lowering applies at once
// only for a member of the security group; otherwise it opens a review and returns it.
func (r *Registry) SetClass(by model.Principal, name, class string) (*Review, error) {
	if err := r.cfg.Classes.Check(class); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	o, ok := r.objects[name]
	if !ok {
		return nil, fmt.Errorf("unknown object %q", name)
	}
	from := o.DataClass
	if r.cfg.Classes.Rank(class) >= r.cfg.Classes.Rank(from) || by.InGroup(r.cfg.SecurityGroup) {
		o.DataClass = class
		r.onEvent(Event{Action: "object.class_change", Actor: by.ID, Object: name, Detail: from + " -> " + class})
		return nil, nil
	}
	rv := Review{ID: r.nextID, Object: name, From: from, To: class, Requester: by.ID}
	r.reviews[rv.ID] = rv
	r.nextID++
	r.onEvent(Event{Action: "object.class_review_opened", Actor: by.ID, Object: name, Detail: from + " -> " + class})
	return &rv, nil
}

// Approve applies a pending review. Only a member of the security group may approve.
func (r *Registry) Approve(by model.Principal, id int) error {
	if !by.InGroup(r.cfg.SecurityGroup) {
		return errors.New("only the security group can approve lowering a data class")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rv, ok := r.reviews[id]
	if !ok {
		return fmt.Errorf("unknown review %d", id)
	}
	if o, ok := r.objects[rv.Object]; ok {
		o.DataClass = rv.To
	}
	delete(r.reviews, id)
	r.onEvent(Event{Action: "object.class_change", Actor: by.ID, Object: rv.Object, Detail: rv.From + " -> " + rv.To + " (review " + fmt.Sprint(id) + ")"})
	return nil
}

// Reviews returns pending reviews.
func (r *Registry) Reviews() []Review {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Review, 0, len(r.reviews))
	for _, rv := range r.reviews {
		out = append(out, rv)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
