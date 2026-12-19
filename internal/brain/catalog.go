package brain

import (
	"context"
	"encoding/json"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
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
	types, classes, tags, owners := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}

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
		// A value's count is what picking it would leave: every other filter applies.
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
				item := CatalogItem{Name: res.Name, Type: res.Type, DataClass: res.DataClass, Owner: owner, Comment: res.Comment, Readable: d.Allow}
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

	if s.Audit != nil {
		b, _ := json.Marshal(map[string]any{"query": clip(text, MaxQueryBytes), "filters": len(q.Types) + len(q.Classes) + len(q.Tags) + len(q.Owners),
			"results": page.Total, "duration_ms": time.Since(start).Milliseconds()})
		rec := audit.Record{Actor: c.Principal.Ref(), Action: "catalog.search", Decision: "allow", RequestID: c.Session, Details: b}
		if err := s.Audit.Write(ctx, rec); err != nil {
			slog.Error("audit write failed; refusing the search", "err", err)
			return CatalogPage{}, ErrAudit
		}
	}
	return page, nil
}
