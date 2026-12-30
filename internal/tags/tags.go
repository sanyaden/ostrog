// Package tags keeps governed tags and mandatory data classes for every object.
package tags

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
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
type Event struct {
	Action, Actor, Object, Detail string
	// RequestID ties the audit record of a change to its stored version.
	RequestID string
	// Requester is who asked for the change, when it is applied on someone's request.
	Requester string
	// Changes lists the fields an accepted change touches, with old and new values.
	Changes []FieldChange
}

// FieldChange is one field of an accepted change. Old is nil when the field was added,
// New is nil when it was removed.
type FieldChange struct {
	Field    string
	Old, New *string
}

// Fields a change can name. A tag is FieldTagPrefix followed by its key.
const (
	FieldDescription = "description"
	FieldClass       = "data_class"
	FieldTagPrefix   = "tag:"
	// FieldColumnPrefix, followed by a column's name, is that column's description.
	FieldColumnPrefix = "column:"
)

// ErrNotStored is returned when an accepted change could not be stored. Nothing changed.
var ErrNotStored = errors.New("the change could not be stored; nothing was changed")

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
	// classMu guards classes: the default classes of schemas set at run time. They win
	// over the configuration's.
	classMu sync.RWMutex
	classes map[string]string
	// persist, when set, stores an accepted change before it takes effect. An error
	// refuses the change.
	persist func(Event) error
	// stored holds, per object and field, the value of the latest stored change. It is
	// applied over whatever a registration brings.
	stored map[string]map[string]*string
}

// PersistWith makes the registry store every accepted change with f before applying it.
func (r *Registry) PersistWith(f func(Event) error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.persist = f
}

func str(s string) *string { return &s }

func requestID() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic(err) // the system's random source is broken; nothing sensible can continue
	}
	return hex.EncodeToString(b)
}

// commitLocked stores an accepted change, if a store is set. The caller applies the
// change only when this returns nil.
func (r *Registry) commitLocked(e Event) error {
	if r.persist == nil {
		return nil
	}
	if err := r.persist(e); err != nil {
		return fmt.Errorf("%w: %w", ErrNotStored, err)
	}
	r.rememberLocked(e.Object, e.Changes)
	return nil
}

func (r *Registry) rememberLocked(object string, changes []FieldChange) {
	if r.stored == nil {
		r.stored = map[string]map[string]*string{}
	}
	if r.stored[object] == nil {
		r.stored[object] = map[string]*string{}
	}
	for _, c := range changes {
		r.stored[object][c.Field] = c.New
	}
}

// overlayLocked brings an object to the state of its stored changes.
func (r *Registry) overlayLocked(o *model.Resource) {
	for field, v := range r.stored[o.Name] {
		switch {
		case field == FieldDescription:
			o.Comment = ""
			if v != nil {
				o.Comment = *v
			}
		case field == FieldClass:
			if v != nil && r.cfg.Classes.Check(*v) == nil {
				o.DataClass = *v
			}
		case strings.HasPrefix(field, FieldColumnPrefix):
			for i := range o.Columns {
				if o.Columns[i].Name == strings.TrimPrefix(field, FieldColumnPrefix) {
					o.Columns[i].Comment = ""
					if v != nil {
						o.Columns[i].Comment = *v
					}
				}
			}
		case strings.HasPrefix(field, FieldTagPrefix):
			key := strings.TrimPrefix(field, FieldTagPrefix)
			if v == nil {
				delete(o.Tags, key)
			} else {
				if o.Tags == nil {
					o.Tags = map[string]string{}
				}
				o.Tags[key] = *v
			}
		}
	}
}

// ApplyStored takes changes read from the store, in the order they were stored, and
// brings the registered objects to their state. Objects registered later get it too.
// It records no events: these changes were recorded when they were accepted.
func (r *Registry) ApplyStored(object string, changes []FieldChange) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rememberLocked(object, changes)
	if o, ok := r.objects[object]; ok {
		r.overlayLocked(o)
	}
}

// Edit changes an object's description and tags. A nil comment or nil tags leaves that
// part as it is; tags, when given, replace the object's tags and must come from the
// dictionary. It reports whether anything changed. The caller is responsible for
// checking that by may modify the object.
func (r *Registry) Edit(by model.Principal, name string, comment *string, newTags map[string]string) (bool, error) {
	return r.EditFor(by, "", name, comment, newTags)
}

// EditFor is Edit for a change applied on the request of requester (a typed reference).
func (r *Registry) EditFor(by model.Principal, requester, name string, comment *string, newTags map[string]string) (bool, error) {
	return r.EditNoted(by, requester, "", name, comment, newTags)
}

// EditNoted is EditFor with a note for the audit record, such as the rule that let the
// change apply.
func (r *Registry) EditNoted(by model.Principal, requester, note, name string, comment *string, newTags map[string]string) (bool, error) {
	if newTags != nil {
		if err := r.ValidateTags(newTags); err != nil {
			return false, err
		}
	}
	if comment != nil && len(*comment) > MaxDescription {
		return false, fmt.Errorf("a description is at most %d characters", MaxDescription)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	o, ok := r.objects[name]
	if !ok {
		return false, fmt.Errorf("unknown object %q", name)
	}
	var changes []FieldChange
	if comment != nil && *comment != o.Comment {
		c := FieldChange{Field: FieldDescription, New: comment}
		if o.Comment != "" {
			c.Old = str(o.Comment)
		}
		if *comment == "" {
			c.New = nil
		}
		changes = append(changes, c)
	}
	if newTags != nil {
		keys := map[string]bool{}
		for k := range o.Tags {
			keys[k] = true
		}
		for k := range newTags {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			old, had := o.Tags[k]
			now, has := newTags[k]
			switch {
			case had && !has:
				changes = append(changes, FieldChange{Field: FieldTagPrefix + k, Old: str(old)})
			case !had && has:
				changes = append(changes, FieldChange{Field: FieldTagPrefix + k, New: str(now)})
			case old != now:
				changes = append(changes, FieldChange{Field: FieldTagPrefix + k, Old: str(old), New: str(now)})
			}
		}
	}
	if len(changes) == 0 {
		return false, nil // a save that changes nothing is not a change
	}
	e := Event{Action: "object.edit", Actor: by.Ref(), Object: name, RequestID: requestID(), Requester: requester, Changes: changes}
	fields := make([]string, len(changes))
	for i, c := range changes {
		fields[i] = c.Field
	}
	e.Detail = strings.Join(fields, ", ")
	if requester != "" {
		e.Detail += " (requested by " + requester + ")"
	}
	if note != "" {
		e.Detail += " (" + note + ")"
	}
	if err := r.commitLocked(e); err != nil {
		return false, err
	}
	r.rememberLocked(name, changes)
	r.overlayLocked(o)
	r.onEvent(e)
	return true, nil
}

// ErrNoColumn is returned for a column the object does not have.
var ErrNoColumn = errors.New("the object has no such column")

// DescribeColumn changes the description of one column on behalf of by, for requester
// (a typed reference, or empty), with a note for the audit record. It reports whether
// anything changed. The caller is responsible for checking that by may modify the object.
func (r *Registry) DescribeColumn(by model.Principal, requester, note, name, column, text string) (bool, error) {
	if len(text) > MaxDescription {
		return false, fmt.Errorf("a description is at most %d characters", MaxDescription)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	o, ok := r.objects[name]
	if !ok {
		return false, fmt.Errorf("unknown object %q", name)
	}
	var col *model.Column
	for i := range o.Columns {
		if o.Columns[i].Name == column {
			col = &o.Columns[i]
		}
	}
	if col == nil {
		return false, ErrNoColumn
	}
	if col.Comment == text {
		return false, nil
	}
	c := FieldChange{Field: FieldColumnPrefix + column}
	if col.Comment != "" {
		c.Old = str(col.Comment)
	}
	if text != "" {
		c.New = str(text)
	}
	e := Event{Action: "object.edit", Actor: by.Ref(), Object: name, RequestID: requestID(), Requester: requester, Changes: []FieldChange{c}, Detail: c.Field}
	if requester != "" {
		e.Detail += " (requested by " + requester + ")"
	}
	if note != "" {
		e.Detail += " (" + note + ")"
	}
	if err := r.commitLocked(e); err != nil {
		return false, err
	}
	r.rememberLocked(name, e.Changes)
	col.Comment = text
	r.onEvent(e)
	return true, nil
}

// MaxDescription bounds an object's description.
const MaxDescription = 4000

// TagDictionary returns the governed tags: every key with its allowed values, sorted.
func (r *Registry) TagDictionary() map[string][]string {
	out := map[string][]string{}
	for k, vals := range r.dict {
		for v := range vals {
			out[k] = append(out[k], v)
		}
		sort.Strings(out[k])
	}
	return out
}

// ErrNoClass is returned when an object is registered without a data class.
var ErrNoClass = errors.New("data class is required")

// ErrAboveSchemaLimit is returned when a class is higher than the object's schema allows.
var ErrAboveSchemaLimit = errors.New("data class is above the schema's limit")

// NewRegistry validates cfg and returns an empty registry.
func NewRegistry(cfg Config, onEvent func(Event)) (*Registry, error) {
	if len(cfg.Classes) == 0 {
		cfg.Classes = model.DefaultLadder
	}
	if err := cfg.Classes.Validate(); err != nil {
		return nil, err
	}
	if cfg.SecurityGroup == "" {
		cfg.SecurityGroup = "security"
	}
	if !model.ValidID(cfg.SecurityGroup) {
		return nil, fmt.Errorf("invalid security group %q", cfg.SecurityGroup)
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
	for _, m := range []map[string]string{cfg.SchemaDefaults, cfg.SchemaMax} {
		for s, c := range m {
			if !model.ValidName(s, 2, 2) {
				return nil, fmt.Errorf("schema %q must be written as catalog.schema", s)
			}
			if err := cfg.Classes.Check(c); err != nil {
				return nil, fmt.Errorf("schema %s: %w", s, err)
			}
		}
	}
	for s, def := range cfg.SchemaDefaults {
		if limit, ok := cfg.SchemaMax[s]; ok && cfg.Classes.Rank(def) > cfg.Classes.Rank(limit) {
			return nil, fmt.Errorf("schema %s: default class %s is above its limit %s", s, def, limit)
		}
	}
	return &Registry{cfg: cfg, dict: dict, objects: map[string]*model.Resource{}, reviews: map[int]Review{}, nextID: 1, onEvent: onEvent}, nil
}

// Classes returns the class ladder.
func (r *Registry) Classes() model.Ladder { return append(model.Ladder(nil), r.cfg.Classes...) }

// SecurityGroup returns the name of the security group.
func (r *Registry) SecurityGroup() string { return r.cfg.SecurityGroup }

// SchemaMax returns the highest class allowed in a schema, or "" if unlimited.
func (r *Registry) SchemaMax(schema string) string { return r.cfg.SchemaMax[schema] }

// SchemaDefault returns the default class of a schema, or "" if it has none.
func (r *Registry) SchemaDefault(schema string) string {
	r.classMu.RLock()
	defer r.classMu.RUnlock()
	if c := r.classes[schema]; c != "" {
		return c
	}
	return r.cfg.SchemaDefaults[schema]
}

// CheckSchemaClass reports whether class may be the default of a schema.
func (r *Registry) CheckSchemaClass(schema, class string) error {
	return r.CheckClass(schema+".x", class)
}

// SetSchemaDefaults replaces the default classes set at run time. One the configuration
// no longer allows is left out, so the schema's new objects stay closed or take the
// configuration's default.
func (r *Registry) SetSchemaDefaults(classes map[string]string) {
	kept := map[string]string{}
	for s, c := range classes {
		if model.ValidName(s, 2, 2) && r.CheckSchemaClass(s, c) == nil {
			kept[s] = c
		}
	}
	r.classMu.Lock()
	r.classes = kept
	r.classMu.Unlock()
}

// Schemas lists every schema the registry knows of: those with a default class or a
// limit, and those of the registered objects, sorted.
func (r *Registry) Schemas() []string {
	seen := map[string]bool{}
	for _, m := range []map[string]string{r.cfg.SchemaDefaults, r.cfg.SchemaMax} {
		for s := range m {
			seen[s] = true
		}
	}
	r.classMu.RLock()
	for s := range r.classes {
		seen[s] = true
	}
	r.classMu.RUnlock()
	r.mu.RLock()
	for name := range r.objects {
		seen[schemaOf(name)] = true
	}
	r.mu.RUnlock()
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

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

func schemaOf(name string) string {
	c, s, _ := model.SplitName(name)
	return c + "." + s
}

// Register adds or replaces an object. If the class is empty, the schema default applies;
// with no default, registration is rejected. Replacing an object never lowers its class:
// the higher of the stored and the new class is kept, because lowering needs a review.
func (r *Registry) Register(res model.Resource) (model.Resource, error) {
	return r.register(res, false)
}

// RegisterQuietly is Register without an event for each object, for a run that brings
// thousands and is on record as one.
func (r *Registry) RegisterQuietly(res model.Resource) (model.Resource, error) {
	return r.register(res, true)
}

func (r *Registry) register(res model.Resource, quiet bool) (model.Resource, error) {
	if !model.ValidName(res.Name, 3, 3) {
		return model.Resource{}, fmt.Errorf("object name %q must be catalog.schema.object", res.Name)
	}
	if res.DataClass == "" {
		res.DataClass = r.SchemaDefault(schemaOf(res.Name))
	}
	if res.DataClass == "" {
		return model.Resource{}, ErrNoClass
	}
	if err := r.cfg.Classes.Check(res.DataClass); err != nil {
		return model.Resource{}, err
	}
	if limit := r.cfg.SchemaMax[schemaOf(res.Name)]; limit != "" && r.cfg.Classes.Rank(res.DataClass) > r.cfg.Classes.Rank(limit) {
		return model.Resource{}, fmt.Errorf("%w: %s is above %s for %s", ErrAboveSchemaLimit, res.DataClass, limit, schemaOf(res.Name))
	}
	if res.Owner != "" {
		if _, err := model.ParseRef(res.Owner); err != nil {
			return model.Resource{}, fmt.Errorf("owner: %w", err)
		}
	}
	if err := r.ValidateTags(res.Tags); err != nil {
		return model.Resource{}, err
	}
	seen := map[string]bool{}
	for _, col := range res.Columns {
		if col.Name == "" {
			return model.Resource{}, errors.New("column name is required")
		}
		// Column names compare without case, as they do in the query engines.
		if seen[strings.ToLower(col.Name)] {
			return model.Resource{}, fmt.Errorf("column %s is listed twice", col.Name)
		}
		seen[strings.ToLower(col.Name)] = true
		if err := r.ValidateTags(col.Tags); err != nil {
			return model.Resource{}, fmt.Errorf("column %s: %w", col.Name, err)
		}
	}
	cp := res.Clone()
	r.mu.Lock()
	kept := ""
	if old, ok := r.objects[res.Name]; ok && r.cfg.Classes.Rank(old.DataClass) > r.cfg.Classes.Rank(cp.DataClass) {
		kept = cp.DataClass
		cp.DataClass = old.DataClass
	}
	r.objects[res.Name] = &cp
	r.overlayLocked(&cp) // stored changes win over what a registration brings
	out := cp.Clone()
	r.mu.Unlock()
	if quiet {
		return out, nil
	}
	detail := "class " + out.DataClass
	if kept != "" {
		detail += " (kept; registration asked for " + kept + ", lowering needs a review)"
	}
	r.onEvent(Event{Action: "object.register", Object: res.Name, Detail: detail})
	return out, nil
}

// Get returns a copy of an object's metadata.
func (r *Registry) Get(name string) (model.Resource, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	o, ok := r.objects[name]
	if !ok {
		return model.Resource{}, false
	}
	return o.Clone(), true
}

// SetColumns replaces the columns of an object that is read again, such as a file with new
// contents. A column that stays keeps its tags, and stored descriptions apply again.
func (r *Registry) SetColumns(name string, columns []model.Column) {
	r.mu.Lock()
	defer r.mu.Unlock()
	o, ok := r.objects[name]
	if !ok {
		return
	}
	next := make([]model.Column, 0, len(columns))
	for _, c := range columns {
		if old, had := o.Column(c.Name); had {
			c.Tags = old.Tags
		}
		next = append(next, c)
	}
	o.Columns = next
	r.overlayLocked(o)
}

// Unregister takes an object out of the registry, so that it is closed like any object
// nobody registered: it cannot be seen, read or changed. Its stored changes are kept and
// apply again if the object is registered again. It reports whether the object was there.
func (r *Registry) Unregister(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.objects[name]
	delete(r.objects, name)
	return ok
}

// List returns a copy of every registered object, sorted by name.
func (r *Registry) List() []model.Resource {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]model.Resource, 0, len(r.objects))
	for _, o := range r.objects {
		out = append(out, o.Clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Len returns the number of registered objects.
func (r *Registry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.objects)
}

// SetClass changes an object's class. Raising applies at once. Lowering applies at once
// only for a member of the security group; otherwise it opens a review and returns it.
// The caller is responsible for checking that by may modify the object (authz.SetClass does).
func (r *Registry) SetClass(by model.Principal, name, class string) (*Review, error) {
	return r.SetClassNoted(by, "", "", name, class)
}

// CheckClass reports whether class is a known class that the object's schema accepts.
func (r *Registry) CheckClass(name, class string) error {
	if err := r.cfg.Classes.Check(class); err != nil {
		return err
	}
	if limit := r.cfg.SchemaMax[schemaOf(name)]; limit != "" && r.cfg.Classes.Rank(class) > r.cfg.Classes.Rank(limit) {
		return fmt.Errorf("%w: %s is above %s for %s", ErrAboveSchemaLimit, class, limit, schemaOf(name))
	}
	return nil
}

// Raises reports whether class is above the object's current class.
func (r *Registry) Raises(name, class string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	o, ok := r.objects[name]
	return ok && r.cfg.Classes.Rank(class) > r.cfg.Classes.Rank(o.DataClass)
}

// SetClassNoted is SetClass for a change applied on the request of requester (a typed
// reference, or empty), with a note for the audit record.
func (r *Registry) SetClassNoted(by model.Principal, requester, note, name, class string) (*Review, error) {
	if err := r.CheckClass(name, class); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	o, ok := r.objects[name]
	if !ok {
		return nil, fmt.Errorf("unknown object %q", name)
	}
	from := o.DataClass
	if from == class {
		return nil, nil
	}
	if r.cfg.Classes.Rank(class) > r.cfg.Classes.Rank(from) || by.InGroup(r.cfg.SecurityGroup) {
		e := Event{Action: "object.class_change", Actor: by.Ref(), Object: name, Detail: from + " -> " + class, RequestID: requestID(), Requester: requester,
			Changes: []FieldChange{{Field: FieldClass, Old: str(from), New: str(class)}}}
		if requester != "" {
			e.Detail += " (requested by " + requester + ")"
		}
		if note != "" {
			e.Detail += " (" + note + ")"
		}
		if err := r.commitLocked(e); err != nil {
			return nil, err
		}
		o.DataClass = class
		r.onEvent(e)
		return nil, nil
	}
	rv := Review{ID: r.nextID, Object: name, From: from, To: class, Requester: by.Ref()}
	r.reviews[rv.ID] = rv
	r.nextID++
	r.onEvent(Event{Action: "object.class_review_opened", Actor: by.Ref(), Object: name, Detail: from + " -> " + class})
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
	delete(r.reviews, id)
	o, ok := r.objects[rv.Object]
	if !ok {
		return fmt.Errorf("object %q of review %d no longer exists", rv.Object, id)
	}
	// The class may have been raised since the review was opened. Never apply a
	// review that would now lower it further than the reviewer was shown.
	if o.DataClass != rv.From {
		return fmt.Errorf("review %d is stale: class of %s is now %s, not %s", id, rv.Object, o.DataClass, rv.From)
	}
	e := Event{Action: "object.class_change", Actor: by.Ref(), Object: rv.Object, Detail: rv.From + " -> " + rv.To + " (review " + fmt.Sprint(id) + ")",
		RequestID: requestID(), Changes: []FieldChange{{Field: FieldClass, Old: str(rv.From), New: str(rv.To)}}}
	if err := r.commitLocked(e); err != nil {
		r.reviews[id] = rv // the review stays open: nothing was decided
		return err
	}
	o.DataClass = rv.To
	r.onEvent(e)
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
