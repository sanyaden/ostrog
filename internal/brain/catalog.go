package brain

import (
	"context"
	"encoding/json"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/changerules"
	"github.com/sanyaden/ostrog/internal/model"
)

// CatalogQuery is a search of the catalog by a person: free text and filters. Values of
// one filter widen the search (any of them), except tags, which narrow it (all of them).
// Different filters always narrow.
type CatalogQuery struct {
	Q       string
	Types   []string
	Classes []string
	Tags    []string // "key=value"
	Owners  []string // typed references, as in grants
	Schemas []string // catalog.schema
	Formats []string // kinds of file, such as "document"
	Offset  int
	Limit   int
}

// Limits of one catalog search.
const (
	DefaultCatalogPage = 50
	MaxCatalogPage     = 100
	MaxFilterValues    = 20
	MaxQueryBytes      = 200
)

// CatalogItem is an object in a result list: what it is, never what it holds.
type CatalogItem struct {
	Name      string            `json:"name"`
	Type      string            `json:"type,omitempty"`
	Format    string            `json:"format,omitempty"`
	DataClass string            `json:"data_class"`
	Owner     string            `json:"owner,omitempty"`
	Comment   string            `json:"comment,omitempty"`
	Tags      map[string]string `json:"tags,omitempty"`
	Readable  bool              `json:"readable"`
}

// Count says how many objects a filter value would leave, given the text and the
// other filters as they are now.
type Count struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// CatalogPage is one page of results with the counts of every filter.
type CatalogPage struct {
	Total   int           `json:"total"`
	Offset  int           `json:"offset"`
	Items   []CatalogItem `json:"items"`
	Types   []Count       `json:"types"`
	Classes []Count       `json:"classes"`
	Tags    []Count       `json:"tags"`
	Owners  []Count       `json:"owners"`
	Schemas []Count       `json:"schemas"`
	Formats []Count       `json:"formats"`
}

// OwnerOf returns who answers for the object: its own owner, or else the owner of its
// schema, or else of its catalog.
func (s *Service) OwnerOf(name string) string {
	c, sch, _ := model.SplitName(name)
	for _, securable := range []string{name, c + "." + sch, c} {
		if o := s.Authz.Grants.Owner(securable); o != "" {
			return o
		}
	}
	return ""
}

func oneOf(list []string, v string) bool {
	if len(list) == 0 {
		return true
	}
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func hasTags(tags map[string]string, want []string) bool {
	for _, w := range want {
		k, v, ok := strings.Cut(w, "=")
		if !ok || tags[k] != v {
			return false
		}
		if _, present := tags[k]; !present {
			return false
		}
	}
	return true
}

func matchesText(r model.Resource, q string) bool {
	if q == "" || matches(r, q) {
		return true
	}
	for k, v := range r.Tags {
		if strings.Contains(strings.ToLower(k), q) || strings.Contains(strings.ToLower(v), q) {
			return true
		}
	}
	return false
}

func counts(m map[string]int) []Count {
	out := make([]Count, 0, len(m))
	for v, n := range m {
		out = append(out, Count{Value: v, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Value < out[j].Value
	})
	return out
}

// Catalog searches the objects the person holds BROWSE on. Objects they may not browse
// are not in the results and not in any count. It returns metadata only.
func (s *Service) Catalog(ctx context.Context, c Caller, q CatalogQuery) (CatalogPage, error) {
	start := time.Now()
	if q.Limit <= 0 || q.Limit > MaxCatalogPage {
		q.Limit = DefaultCatalogPage
	}
	if q.Offset < 0 {
		q.Offset = 0
	}
	text := strings.ToLower(strings.TrimSpace(q.Q))
	page := CatalogPage{Offset: q.Offset, Items: []CatalogItem{}}
	types, classes, tags, owners, schemas, formats := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}

	for _, res := range s.Authz.Objects.List() { // sorted by name
		if _, ok := s.Authz.Browse(c.Principal, res.Name); !ok {
			continue
		}
		if !matchesText(res, text) {
			continue
		}
		owner := s.OwnerOf(res.Name)
		okType, okClass := oneOf(q.Types, res.Type), oneOf(q.Classes, res.DataClass)
		okOwner, okTags := oneOf(q.Owners, owner), hasTags(res.Tags, q.Tags)
		cat, sch, _ := model.SplitName(res.Name)
		schema := cat + "." + sch
		// A value's count is what picking it would leave: every other filter applies.
		okFormat := oneOf(q.Formats, res.Format)
		if okType && okClass && okOwner && okTags && okFormat {
			schemas[schema]++
		}
		if !oneOf(q.Schemas, schema) {
			continue
		}
		if okType && okClass && okOwner && okTags && res.Format != "" {
			formats[res.Format]++
		}
		if !okFormat {
			continue
		}
		if okClass && okOwner && okTags {
			types[res.Type]++
		}
		if okType && okOwner && okTags {
			classes[res.DataClass]++
		}
		if okType && okClass && okTags {
			owners[owner]++
		}
		if okType && okClass && okOwner && okTags {
			for k, v := range res.Tags {
				tags[k+"="+v]++
			}
			if page.Total >= q.Offset && len(page.Items) < q.Limit {
				_, d := s.Authz.Read(c.Principal, res.Name, nil)
				item := CatalogItem{Name: res.Name, Type: res.Type, Format: res.Format, DataClass: res.DataClass, Owner: owner, Comment: res.Comment, Readable: d.Allow}
				if len(res.Tags) > 0 {
					item.Tags = map[string]string{}
					for k, v := range res.Tags {
						item.Tags[k] = v
					}
				}
				page.Items = append(page.Items, item)
			}
			page.Total++
		}
	}
	page.Types, page.Classes, page.Tags, page.Owners = counts(types), counts(classes), counts(tags), counts(owners)
	page.Schemas, page.Formats = counts(schemas), counts(formats)

	if s.Audit != nil {
		b, _ := json.Marshal(map[string]any{"query": clip(text, MaxQueryBytes), "filters": len(q.Types) + len(q.Classes) + len(q.Tags) + len(q.Owners) + len(q.Schemas) + len(q.Formats),
			"results": page.Total, "duration_ms": time.Since(start).Milliseconds()})
		rec := audit.Record{Actor: c.Principal.Ref(), Action: "catalog.search", Decision: "allow", RequestID: c.Session, Details: b}
		if err := s.Audit.Write(ctx, rec); err != nil {
			slog.Error("audit write failed; refusing the search", "err", err)
			return CatalogPage{}, ErrAudit
		}
	}
	return page, nil
}

// ObjectColumn is a column on an object page.
type ObjectColumn struct {
	Name   string            `json:"name"`
	Type   string            `json:"type,omitempty"`
	Masked bool              `json:"masked,omitempty"`
	Tags   map[string]string `json:"tags,omitempty"`
	// Comment is the column's description.
	Comment string `json:"comment,omitempty"`
}

// Action is something the interface can offer on an object, with the decision for this
// person. Only actions that exist are listed.
type Action struct {
	Name    string `json:"action"`
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason,omitempty"` // why not, when denied
	// Outcome says what the change rules do with an allowed change: "apply" at once,
	// "wait" for the Approver role ("owner" or "security"), or "refuse".
	Outcome  string `json:"outcome,omitempty"`
	Approver string `json:"approver,omitempty"`
}

// The actions that exist.
const (
	ActionChangeClass     = "change_class"
	ActionEditDescription = "edit_description"
	ActionChangeTags      = "change_tags"
	ActionSeeHistory      = "see_history"
	ActionRequestChange   = "request_change"
)

// ReasonEditDirectly is why a person who may change an object is not offered a request.
const ReasonEditDirectly = "edit_directly"

// ObjectPage is everything the interface shows about one object.
type ObjectPage struct {
	CatalogItem
	RowFiltered bool           `json:"row_filtered,omitempty"`
	Columns     []ObjectColumn `json:"columns"`
	// Classes are the data classes from lowest to highest; MaxClass, when set, is the
	// highest class the object's schema accepts.
	Classes  []string `json:"classes"`
	MaxClass string   `json:"max_class,omitempty"`
	Actions  []Action `json:"actions"`
	// TagDictionary lists the governed tags a person may choose from: key to values.
	TagDictionary map[string][]string `json:"tag_dictionary"`
}

// Object returns the page of one object the person holds BROWSE on. An object they may
// not browse answers exactly like one that does not exist.
func (s *Service) Object(ctx context.Context, c Caller, name string) (ObjectPage, error) {
	start := time.Now()
	record := func(object, decision string) error {
		if s.Audit == nil {
			return nil
		}
		b, _ := json.Marshal(map[string]any{"duration_ms": time.Since(start).Milliseconds()})
		rec := audit.Record{Actor: c.Principal.Ref(), Action: "catalog.object", Object: object, Decision: decision, RequestID: c.Session, Details: b}
		if err := s.Audit.Write(ctx, rec); err != nil {
			slog.Error("audit write failed; refusing the call", "err", err)
			return ErrAudit
		}
		return nil
	}
	res, ok := s.Authz.Browse(c.Principal, name)
	if !ok {
		object := name
		if !model.ValidName(name, 3, 3) {
			object = "(invalid name)"
		}
		if err := record(object, "deny"); err != nil {
			return ObjectPage{}, err
		}
		return ObjectPage{}, ErrNotFound
	}
	_, d := s.Authz.Read(c.Principal, res.Name, nil)
	page := ObjectPage{
		CatalogItem: CatalogItem{Name: res.Name, Type: res.Type, Format: res.Format, DataClass: res.DataClass, Owner: s.OwnerOf(res.Name), Comment: res.Comment, Readable: d.Allow},
		RowFiltered: len(d.RowFilters) > 0,
		Columns:     []ObjectColumn{},
		Classes:     append([]string(nil), s.Authz.Objects.Classes()...),
	}
	if len(res.Tags) > 0 {
		page.Tags = map[string]string{}
		for k, v := range res.Tags {
			page.Tags[k] = v
		}
	}
	cat, sch, _ := model.SplitName(res.Name)
	page.MaxClass = s.Authz.Objects.SchemaMax(cat + "." + sch)
	for _, col := range res.Columns {
		oc := ObjectColumn{Name: col.Name}
		// A masked column, or any column of an object the person cannot read, is not
		// described beyond its name.
		if _, masked := d.Masks[col.Name]; masked || !d.Allow {
			oc.Masked = masked
		} else {
			oc.Type = col.Type
			oc.Comment = col.Comment
			if len(col.Tags) > 0 {
				oc.Tags = map[string]string{}
				for k, v := range col.Tags {
					oc.Tags[k] = v
				}
			}
		}
		page.Columns = append(page.Columns, oc)
	}
	allowed, reason := s.Authz.MayChangeClass(c.Principal, res.Name)
	edit, why := s.Authz.MayEdit(c.Principal, res.Name)
	// What the rules do with a change this person is allowed to make. For a class it is
	// the answer for a raise. A change of class or of a tag waits for security, except
	// from a person in the security group, who makes it at once.
	p := c.Principal
	security := p.Kind == model.KindUser && p.OnBehalfOf == nil && p.InGroup(s.Authz.Objects.SecurityGroup())
	ruled := func(a Action, kind string) Action {
		if a.Allowed && s.Rules != nil {
			d := s.Rules.For(c.Principal, page.Owner == c.Principal.Ref(), res, kind)
			if changerules.Floored(kind) && d.Outcome == changerules.Wait {
				d.Approver = changerules.ApproverSecurity
				if security {
					d.Outcome, d.Approver = changerules.Apply, ""
				}
			}
			a.Outcome, a.Approver = d.Outcome, d.Approver
		}
		return a
	}
	page.Actions = []Action{
		ruled(Action{Name: ActionEditDescription, Allowed: edit, Reason: why}, changerules.ActionDescription),
		ruled(Action{Name: ActionChangeTags, Allowed: edit, Reason: why}, changerules.ActionTag),
		ruled(Action{Name: ActionChangeClass, Allowed: allowed, Reason: reason}, changerules.ActionClassRaise),
		{Name: ActionSeeHistory, Allowed: true}, // whoever may browse the object may see its history
	}
	// A person who may see the object but not change it asks its owner instead.
	request := Action{Name: ActionRequestChange, Allowed: !edit && why == authz.ReasonNeedsModify}
	if edit {
		request.Reason = ReasonEditDirectly
	} else if !request.Allowed {
		request.Reason = why
	}
	page.Actions = append(page.Actions, request)
	page.TagDictionary = s.Authz.Objects.TagDictionary()
	if err := record(res.Name, "allow"); err != nil {
		return ObjectPage{}, err
	}
	return page, nil
}
