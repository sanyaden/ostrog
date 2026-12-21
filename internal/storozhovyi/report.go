package storozhovyi

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"
)

// Ways a request reaches data. They are read from the action's name.
const (
	WayTrino   = "trino"   // the Trino gateway: actions "gateway.*"
	WayMCP     = "mcp"     // an agent over MCP: actions "mcp.*"
	WayCatalog = "catalog" // an engine talking to the catalog through the guard
	WayAPI     = "api"     // the service's own API and web interface
)

// Decisions as the log writes them. Anything else (the guard's "forward", an empty
// decision of a system event) is counted as "other".
const (
	allow = "allow"
	deny  = "deny"
)

// Options select the period and the size of the report.
type Options struct {
	// To is the end of the period (exclusive).
	To time.Time
	// Days is the length of the period; the period before it, of the same length, is
	// what "new" and "grew" are measured against. Zero means 7.
	Days int
	// Top caps every table. Zero means 20.
	Top int
	// SpikeFactor and SpikeMin say when refusals "grew": at least SpikeMin of them, and
	// at least SpikeFactor times the period before. Zero means 2 and 10.
	SpikeFactor float64
	SpikeMin    int
}

func (o Options) withDefaults() Options {
	if o.Days <= 0 {
		o.Days = 7
	}
	if o.Top <= 0 {
		o.Top = 20
	}
	if o.SpikeFactor <= 0 {
		o.SpikeFactor = 2
	}
	if o.SpikeMin <= 0 {
		o.SpikeMin = 10
	}
	return o
}

// Counts are the decisions of a group of records.
type Counts struct {
	Total   int64 `json:"total"`
	Allowed int64 `json:"allowed"`
	Denied  int64 `json:"denied"`
	Other   int64 `json:"other"`
}

func (c *Counts) add(decision string) {
	c.Total++
	switch decision {
	case allow:
		c.Allowed++
	case deny:
		c.Denied++
	default:
		c.Other++
	}
}

// WayRow sums one way of reaching data.
type WayRow struct {
	Way    string `json:"way"`
	Actors int    `json:"actors"`
	Counts
}

// AccessRow is one line of the map: who reached which object, by which way.
type AccessRow struct {
	Actor      string `json:"actor"`
	OnBehalfOf string `json:"on_behalf_of,omitempty"`
	Way        string `json:"way"`
	Object     string `json:"object"`
	Counts
}

// RefusalRow counts the refusals of one action on one object for one actor.
type RefusalRow struct {
	Actor      string `json:"actor"`
	OnBehalfOf string `json:"on_behalf_of,omitempty"`
	Action     string `json:"action"`
	Object     string `json:"object,omitempty"`
	Count      int64  `json:"count"`
}

// CountRow is a name with a number.
type CountRow struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

// GrowthRow is an actor whose refusals grew.
type GrowthRow struct {
	Actor  string `json:"actor"`
	Before int64  `json:"before"`
	Now    int64  `json:"now"`
}

// List is a capped list of names with the number of names it was cut from.
type List struct {
	Total int      `json:"total"`
	Names []string `json:"names"`
}

// Report is one period of the audit log, summed up.
type Report struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
	// Records and RecordsBefore count the records of the period and of the one before.
	Records       int64 `json:"records"`
	RecordsBefore int64 `json:"records_before"`
	Actors        int   `json:"actors"`
	Objects       int   `json:"objects"`

	Ways   []WayRow    `json:"ways"`
	Access []AccessRow `json:"access"`

	Refusals []RefusalRow `json:"refusals"`
	// UnknownCallers are callers the service could not tie to a person or a registered
	// client: a name the directory does not hold, a bare token, nobody at all.
	UnknownCallers []CountRow `json:"unknown_callers"`
	// AroundTheGateway are objects for which an engine asked the catalog for direct
	// storage access and the guard refused: attempts to read around the gateway.
	AroundTheGateway []CountRow `json:"around_the_gateway"`
	// Attempts are refused actions on the service itself: changing the audit log or a
	// stored version, operator actions by a non-operator, refused tokens.
	Attempts []RefusalRow `json:"attempts"`

	NewActors      List        `json:"new_actors"`
	NewObjects     List        `json:"new_objects"`
	RefusalsGrew   []GrowthRow `json:"refusals_grew"`
	NotInThisStage []string    `json:"not_in_this_stage"`
}

// notInThisStage says plainly what the report cannot show yet, so that an empty table
// is never read as "there is none".
var notInThisStage = []string{
	"Groups and departments: a record names the actor only, so refusals are not summed by group.",
	"Who calls the catalog directly: the guard does not know the caller; such calls appear under a token fingerprint or as anonymous.",
	"Objects without an owner or a data class, and service principals nobody uses: these need the catalog and the directory, which this stage does not read.",
	"Queues and waiting times of change requests: a later stage.",
	"Systems that do not go through Unity Catalog, Trino or MCP: the service never sees them.",
}

// attempts are the actions that are refusals of something done to the service itself.
var attempts = map[string]bool{
	"audit.modify_attempt":             true,
	"object.version_modify_attempt":    true,
	"operator.refused":                 true,
	"identity.token_refused":           true,
	"identity.delegated_token_refused": true,
	"access.explain_refused":           true,
}

// WayOf tells by which way a record's request came, from its action.
func WayOf(action string) string {
	prefix, rest, _ := strings.Cut(action, ".")
	switch prefix {
	case "gateway":
		return WayTrino
	case "mcp":
		return WayMCP
	case "guard":
		return WayCatalog
	case "catalog":
		// The guard writes "catalog." and the HTTP method; the API's own catalog
		// actions are lower-case words.
		if rest != "" && rest == strings.ToUpper(rest) {
			return WayCatalog
		}
	}
	return WayAPI
}

// Unknown reports whether the service could not tie the actor to anyone it knows.
func Unknown(actor string) bool {
	return actor == "anonymous" || strings.HasPrefix(actor, "unknown:") || strings.HasPrefix(actor, "token-sha256:")
}

type accessKey struct{ actor, obo, way, object string }
type refusalKey struct{ actor, obo, action, object string }

type tally struct {
	records  int64
	actors   map[string]*Counts
	objects  map[string]bool
	ways     map[string]*Counts
	wayActor map[string]map[string]bool
	access   map[accessKey]*Counts
	refusals map[refusalKey]int64
	unknown  map[string]int64
	around   map[string]int64
	attempts map[refusalKey]int64
}

func newTally() *tally {
	return &tally{actors: map[string]*Counts{}, objects: map[string]bool{}, ways: map[string]*Counts{},
		wayActor: map[string]map[string]bool{}, access: map[accessKey]*Counts{}, refusals: map[refusalKey]int64{},
		unknown: map[string]int64{}, around: map[string]int64{}, attempts: map[refusalKey]int64{}}
}

func bump(m map[string]*Counts, k, decision string) {
	c := m[k]
	if c == nil {
		c = &Counts{}
		m[k] = c
	}
	c.add(decision)
}

// add counts one record in full: it is a record of the period the report is about.
func (t *tally) add(e Event) {
	t.records++
	way := WayOf(e.Action)
	bump(t.actors, e.Actor, e.Decision)
	bump(t.ways, way, e.Decision)
	if t.wayActor[way] == nil {
		t.wayActor[way] = map[string]bool{}
	}
	t.wayActor[way][e.Actor] = true
	if Unknown(e.Actor) {
		t.unknown[e.Actor]++
	}
	if e.Object != "" {
		t.objects[e.Object] = true
		k := accessKey{e.Actor, e.OnBehalfOf, way, e.Object}
		c := t.access[k]
		if c == nil {
			c = &Counts{}
			t.access[k] = c
		}
		c.add(e.Decision)
	}
	if e.Decision != deny {
		return
	}
	k := refusalKey{e.Actor, e.OnBehalfOf, e.Action, e.Object}
	switch {
	case attempts[e.Action]:
		t.attempts[k]++
	case e.Action == "guard.refuse":
		t.around[e.Object]++
		t.refusals[k]++
	default:
		t.refusals[k]++
	}
}

// before is what is kept of the period before: enough to tell what is new and what grew.
type before struct {
	records int64
	actors  map[string]int64 // refusals per actor
	objects map[string]bool
}

// Build reads the period ending at opt.To and the one before it and sums them up.
func Build(ctx context.Context, src Source, opt Options) (Report, error) {
	opt = opt.withDefaults()
	if opt.To.IsZero() {
		return Report{}, errors.New("storozhovyi: the end of the period is required")
	}
	span := time.Duration(opt.Days) * 24 * time.Hour
	to := opt.To.UTC()
	from := to.Add(-span)

	prev := before{actors: map[string]int64{}, objects: map[string]bool{}}
	err := src.Events(ctx, from.Add(-span), from, func(e Event) error {
		prev.records++
		if _, ok := prev.actors[e.Actor]; !ok {
			prev.actors[e.Actor] = 0
		}
		if e.Decision == deny {
			prev.actors[e.Actor]++
		}
		if e.Object != "" {
			prev.objects[e.Object] = true
		}
		return nil
	})
	if err != nil {
		return Report{}, err
	}
	t := newTally()
	if err := src.Events(ctx, from, to, func(e Event) error { t.add(e); return nil }); err != nil {
		return Report{}, err
	}

	r := Report{From: from, To: to, Records: t.records, RecordsBefore: prev.records,
		Actors: len(t.actors), Objects: len(t.objects), NotInThisStage: notInThisStage}
	for way, c := range t.ways {
		r.Ways = append(r.Ways, WayRow{Way: way, Actors: len(t.wayActor[way]), Counts: *c})
	}
	sort.Slice(r.Ways, func(i, j int) bool {
		return r.Ways[i].Total > r.Ways[j].Total || r.Ways[i].Total == r.Ways[j].Total && r.Ways[i].Way < r.Ways[j].Way
	})

	for k, c := range t.access {
		r.Access = append(r.Access, AccessRow{Actor: k.actor, OnBehalfOf: k.obo, Way: k.way, Object: k.object, Counts: *c})
	}
	sort.Slice(r.Access, func(i, j int) bool {
		a, b := r.Access[i], r.Access[j]
		if a.Total != b.Total {
			return a.Total > b.Total
		}
		return a.Actor+"\x00"+a.OnBehalfOf+"\x00"+a.Way+"\x00"+a.Object < b.Actor+"\x00"+b.OnBehalfOf+"\x00"+b.Way+"\x00"+b.Object
	})
	if len(r.Access) > opt.Top {
		r.Access = r.Access[:opt.Top]
	}

	r.Refusals = refusalRows(t.refusals, opt.Top)
	r.Attempts = refusalRows(t.attempts, opt.Top)
	r.UnknownCallers = countRows(t.unknown, opt.Top)
	r.AroundTheGateway = countRows(t.around, opt.Top)

	// With nothing before the period there is nothing to compare with: everything
	// would be "new", which says nothing.
	if prev.records > 0 {
		var actors, objects []string
		for a := range t.actors {
			if _, ok := prev.actors[a]; !ok {
				actors = append(actors, a)
			}
		}
		for o := range t.objects {
			if !prev.objects[o] {
				objects = append(objects, o)
			}
		}
		r.NewActors, r.NewObjects = capped(actors, opt.Top), capped(objects, opt.Top)
		for a, c := range t.actors {
			was := prev.actors[a]
			if c.Denied >= int64(opt.SpikeMin) && float64(c.Denied) >= opt.SpikeFactor*float64(was) && c.Denied > was {
				r.RefusalsGrew = append(r.RefusalsGrew, GrowthRow{Actor: a, Before: was, Now: c.Denied})
			}
		}
		sort.Slice(r.RefusalsGrew, func(i, j int) bool {
			a, b := r.RefusalsGrew[i], r.RefusalsGrew[j]
			return a.Now > b.Now || a.Now == b.Now && a.Actor < b.Actor
		})
		if len(r.RefusalsGrew) > opt.Top {
			r.RefusalsGrew = r.RefusalsGrew[:opt.Top]
		}
	}
	return r, nil
}

func refusalRows(m map[refusalKey]int64, top int) []RefusalRow {
	out := make([]RefusalRow, 0, len(m))
	for k, n := range m {
		out = append(out, RefusalRow{Actor: k.actor, OnBehalfOf: k.obo, Action: k.action, Object: k.object, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.Actor+"\x00"+a.OnBehalfOf+"\x00"+a.Action+"\x00"+a.Object < b.Actor+"\x00"+b.OnBehalfOf+"\x00"+b.Action+"\x00"+b.Object
	})
	if len(out) > top {
		out = out[:top]
	}
	return out
}

func countRows(m map[string]int64, top int) []CountRow {
	out := make([]CountRow, 0, len(m))
	for k, n := range m {
		out = append(out, CountRow{Name: k, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Count > out[j].Count || out[i].Count == out[j].Count && out[i].Name < out[j].Name
	})
	if len(out) > top {
		out = out[:top]
	}
	return out
}

func capped(names []string, top int) List {
	sort.Strings(names)
	l := List{Total: len(names), Names: names}
	if len(names) > top {
		l.Names = names[:top]
	}
	if l.Names == nil {
		l.Names = []string{}
	}
	return l
}
