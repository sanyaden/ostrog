package storozhovyi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

var ctx = context.Background()

// week is the end of the period every test reports on.
var week = time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)

// fake is a Source over a slice.
type fake struct {
	events []Event
	err    error
}

func (f fake) Events(_ context.Context, from, to time.Time, fn func(Event) error) error {
	if f.err != nil {
		return f.err
	}
	for _, e := range f.events {
		if e.Time.Before(from) || !e.Time.Before(to) {
			continue
		}
		if err := fn(e); err != nil {
			return err
		}
	}
	return nil
}

// at is a moment so many hours before the end of the period.
func at(hoursAgo int) time.Time { return week.Add(-time.Duration(hoursAgo) * time.Hour) }

func ev(hoursAgo int, actor, action, object, decision string) Event {
	return Event{Time: at(hoursAgo), Actor: actor, Action: action, Object: object, Decision: decision}
}

func repeat(n int, e Event) []Event {
	out := make([]Event, n)
	for i := range out {
		out[i] = e
	}
	return out
}

func TestWayIsReadFromTheAction(t *testing.T) {
	for action, want := range map[string]string{
		"gateway.SelectFromColumns": WayTrino,
		"gateway.row_filters":       WayTrino,
		"mcp.query":                 WayMCP,
		"catalog.GET":               WayCatalog,
		"catalog.POST":              WayCatalog,
		"guard.refuse":              WayCatalog,
		"catalog.search":            WayAPI,
		"catalog.object":            WayAPI,
		"catalog.":                  WayAPI,
		"object.edit":               WayAPI,
		"request.file":              WayAPI,
		"noprefix":                  WayAPI,
		"":                          WayAPI,
	} {
		if got := WayOf(action); got != want {
			t.Errorf("WayOf(%q) = %q, want %q", action, got, want)
		}
	}
}

func TestUnknownCallers(t *testing.T) {
	for actor, want := range map[string]bool{
		"anonymous": true, "unknown:mallory": true, "token-sha256:0011223344556677": true,
		"user:alice": false, "sp:research-agent": false, "ostrog": false, "admin": false,
	} {
		if Unknown(actor) != want {
			t.Errorf("Unknown(%q) = %v, want %v", actor, !want, want)
		}
	}
}

// Scenario: the map of who reaches what, with the busiest path first.
func TestAccessMapCountsByActorWayAndObject(t *testing.T) {
	var events []Event
	events = append(events, repeat(5, ev(10, "user:alice", "gateway.SelectFromColumns", "main.sales.orders", "allow"))...)
	events = append(events, repeat(2, ev(11, "user:alice", "gateway.SelectFromColumns", "main.sales.orders", "deny"))...)
	agent := ev(12, "sp:research-agent", "mcp.query", "main.sales.orders", "allow")
	agent.OnBehalfOf = "user:bob"
	events = append(events, repeat(3, agent)...)
	events = append(events, ev(13, "token-sha256:aa", "catalog.GET", "main.sales.orders", "forward"))
	events = append(events, ev(14, "ostrog", "policy.apply", "", "allow")) // no object: not a path

	r, err := Build(ctx, fake{events: events}, Options{To: week})
	if err != nil {
		t.Fatal(err)
	}
	if r.Records != 12 || r.Actors != 4 || r.Objects != 1 {
		t.Fatalf("records %d, actors %d, objects %d", r.Records, r.Actors, r.Objects)
	}
	if !r.From.Equal(week.Add(-7*24*time.Hour)) || !r.To.Equal(week) {
		t.Fatalf("the default period is seven days: %s to %s", r.From, r.To)
	}
	if len(r.Access) != 3 {
		t.Fatalf("paths: %+v", r.Access)
	}
	top := r.Access[0]
	if top.Actor != "user:alice" || top.Way != WayTrino || top.Total != 7 || top.Allowed != 5 || top.Denied != 2 {
		t.Fatalf("busiest path: %+v", top)
	}
	if a := r.Access[1]; a.Actor != "sp:research-agent" || a.OnBehalfOf != "user:bob" || a.Way != WayMCP || a.Total != 3 {
		t.Fatalf("the agent's path keeps the person it acted for: %+v", a)
	}
	if a := r.Access[2]; a.Way != WayCatalog || a.Other != 1 || a.Allowed != 0 {
		t.Fatalf("a forwarded catalog call is neither allowed nor refused: %+v", a)
	}
	ways := map[string]WayRow{}
	for _, w := range r.Ways {
		ways[w.Way] = w
	}
	if ways[WayTrino].Total != 7 || ways[WayTrino].Actors != 1 || ways[WayMCP].Total != 3 || ways[WayCatalog].Total != 1 || ways[WayAPI].Total != 1 {
		t.Fatalf("ways: %+v", r.Ways)
	}
	if r.Ways[0].Way != WayTrino {
		t.Fatalf("ways are ordered by volume: %+v", r.Ways)
	}
}

// Scenario: refusals, callers nobody knows, reads around the gateway, attempts on the service.
func TestRefusalsAndWaysAround(t *testing.T) {
	var events []Event
	events = append(events, repeat(4, ev(5, "user:dave", "gateway.SelectFromColumns", "main.hr.salaries", "deny"))...)
	events = append(events, repeat(2, ev(6, "unknown:mallory", "gateway.ExecuteQuery", "", "deny"))...)
	events = append(events, repeat(3, ev(7, "token-sha256:aa", "guard.refuse", "main.hr.salaries", "deny"))...)
	events = append(events, ev(8, "anonymous", "audit.modify_attempt", "", "deny"))
	events = append(events, ev(8, "user:dave", "operator.refused", "", "deny"))
	events = append(events, ev(9, "user:alice", "gateway.SelectFromColumns", "main.sales.orders", "allow"))

	r, err := Build(ctx, fake{events: events}, Options{To: week})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Refusals) != 3 {
		t.Fatalf("refusals: %+v", r.Refusals)
	}
	if x := r.Refusals[0]; x.Actor != "user:dave" || x.Object != "main.hr.salaries" || x.Count != 4 {
		t.Fatalf("most refused: %+v", x)
	}
	if len(r.AroundTheGateway) != 1 || r.AroundTheGateway[0] != (CountRow{Name: "main.hr.salaries", Count: 3}) {
		t.Fatalf("around the gateway: %+v", r.AroundTheGateway)
	}
	unknown := map[string]int64{}
	for _, c := range r.UnknownCallers {
		unknown[c.Name] = c.Count
	}
	if len(unknown) != 3 || unknown["unknown:mallory"] != 2 || unknown["token-sha256:aa"] != 3 || unknown["anonymous"] != 1 {
		t.Fatalf("unknown callers: %+v", r.UnknownCallers)
	}
	if len(r.Attempts) != 2 {
		t.Fatalf("attempts on the service are listed apart from data refusals: %+v", r.Attempts)
	}
	for _, x := range r.Refusals {
		if attempts[x.Action] {
			t.Fatalf("an attempt on the service is among the data refusals: %+v", x)
		}
	}
}

// Scenario: what is new, and whose refusals grew, against the week before.
func TestChangesAgainstThePeriodBefore(t *testing.T) {
	const lastWeek = 7*24 + 10
	var events []Event
	// The week before: alice and dave were there; dave was refused 3 times, erin 20.
	events = append(events, ev(lastWeek, "user:alice", "gateway.SelectFromColumns", "main.sales.orders", "allow"))
	events = append(events, repeat(3, ev(lastWeek, "user:dave", "gateway.SelectFromColumns", "main.hr.salaries", "deny"))...)
	events = append(events, repeat(20, ev(lastWeek, "user:erin", "gateway.SelectFromColumns", "main.hr.salaries", "deny"))...)
	// This week: dave 12 refusals (grew), erin 25 (not twice as many), frank is new with
	// 9 refusals (below the floor), and a new object appears.
	events = append(events, repeat(12, ev(5, "user:dave", "gateway.SelectFromColumns", "main.hr.salaries", "deny"))...)
	events = append(events, repeat(25, ev(5, "user:erin", "gateway.SelectFromColumns", "main.hr.salaries", "deny"))...)
	events = append(events, repeat(9, ev(5, "user:frank", "gateway.SelectFromColumns", "main.fin.ledger", "deny"))...)
	events = append(events, ev(5, "user:alice", "gateway.SelectFromColumns", "main.sales.orders", "allow"))

	r, err := Build(ctx, fake{events: events}, Options{To: week})
	if err != nil {
		t.Fatal(err)
	}
	if r.RecordsBefore != 24 {
		t.Fatalf("records before: %d", r.RecordsBefore)
	}
	if r.NewActors.Total != 1 || r.NewActors.Names[0] != "user:frank" {
		t.Fatalf("new actors: %+v", r.NewActors)
	}
	if r.NewObjects.Total != 1 || r.NewObjects.Names[0] != "main.fin.ledger" {
		t.Fatalf("new objects: %+v", r.NewObjects)
	}
	if len(r.RefusalsGrew) != 1 || r.RefusalsGrew[0] != (GrowthRow{Actor: "user:dave", Before: 3, Now: 12}) {
		t.Fatalf("refusals grew: %+v", r.RefusalsGrew)
	}

	// A new actor with enough refusals is growth from nothing.
	events = append(events, ev(5, "user:frank", "gateway.SelectFromColumns", "main.fin.ledger", "deny"))
	r, err = Build(ctx, fake{events: events}, Options{To: week})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.RefusalsGrew) != 2 || r.RefusalsGrew[1] != (GrowthRow{Actor: "user:frank", Before: 0, Now: 10}) {
		t.Fatalf("refusals grew: %+v", r.RefusalsGrew)
	}
}

func TestNothingBeforeMeansNothingIsCalledNew(t *testing.T) {
	events := repeat(30, ev(5, "user:dave", "gateway.SelectFromColumns", "main.hr.salaries", "deny"))
	r, err := Build(ctx, fake{events: events}, Options{To: week})
	if err != nil {
		t.Fatal(err)
	}
	if r.NewActors.Total != 0 || r.NewObjects.Total != 0 || len(r.RefusalsGrew) != 0 {
		t.Fatalf("with an empty period before, nothing is new: %+v %+v %+v", r.NewActors, r.NewObjects, r.RefusalsGrew)
	}
	var b bytes.Buffer
	if err := r.Markdown(&b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "nothing to compare with") {
		t.Fatal("the report must say that there is nothing to compare with")
	}
}

func TestPeriodBoundsAndOptions(t *testing.T) {
	events := []Event{
		{Time: week, Actor: "user:late", Action: "mcp.query", Object: "o", Decision: "allow"},                        // the end is exclusive
		{Time: week.Add(-time.Nanosecond), Actor: "user:in", Action: "mcp.query", Object: "o", Decision: "allow"},    // last moment inside
		{Time: week.Add(-24 * time.Hour), Actor: "user:edge", Action: "mcp.query", Object: "o", Decision: "allow"},   // the start is inclusive
		{Time: week.Add(-25 * time.Hour), Actor: "user:before", Action: "mcp.query", Object: "o", Decision: "allow"}, // the period before
	}
	r, err := Build(ctx, fake{events: events}, Options{To: week, Days: 1})
	if err != nil {
		t.Fatal(err)
	}
	if r.Records != 2 || r.RecordsBefore != 1 {
		t.Fatalf("records %d, before %d", r.Records, r.RecordsBefore)
	}

	var many []Event
	for i := range 30 {
		many = append(many, ev(3, fmt.Sprintf("user:u%02d", i), "gateway.SelectFromColumns", fmt.Sprintf("main.s.t%02d", i), "deny"))
	}
	many = append(many, ev(7*24+3, "user:old", "mcp.query", "main.s.old", "allow"))
	r, err = Build(ctx, fake{events: many}, Options{To: week, Top: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Access) != 5 || len(r.Refusals) != 5 || len(r.NewActors.Names) != 5 || r.NewActors.Total != 30 || r.NewObjects.Total != 30 {
		t.Fatalf("every table is capped and says how many there were: %d %d %+v", len(r.Access), len(r.Refusals), r.NewActors)
	}
	if r.Access[0].Actor != "user:u00" || r.NewActors.Names[0] != "user:u00" {
		t.Fatal("equal counts are ordered by name, so two runs give the same report")
	}

	if _, err := Build(ctx, fake{}, Options{}); err == nil {
		t.Fatal("a report needs the end of its period")
	}
	boom := errors.New("boom")
	if _, err := Build(ctx, fake{err: boom}, Options{To: week}); !errors.Is(err, boom) {
		t.Fatalf("a read error is passed on: %v", err)
	}
}

func TestMarkdownShowsEveryPartAndItsLimits(t *testing.T) {
	var events []Event
	events = append(events, ev(7*24+1, "user:alice", "mcp.query", "main.sales.orders", "allow"))
	events = append(events, repeat(11, ev(2, "user:dave", "gateway.SelectFromColumns", "main.hr.salaries", "deny"))...)
	events = append(events, ev(2, "token-sha256:aa", "guard.refuse", "main.hr.salaries", "deny"))
	events = append(events, ev(2, "anonymous", "audit.modify_attempt", "", "deny"))
	r, err := Build(ctx, fake{events: events}, Options{To: week})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := r.Markdown(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"# Watchman report: 2026-12-14 00:00 UTC to 2026-12-21 00:00 UTC",
		"Records in the period: 13 (the period before: 1)",
		"## 1. Who reaches what", "## 2. Refusals and ways around", "## 3. What changed since the period before",
		"| user:dave |  | gateway.SelectFromColumns | main.hr.salaries | 11 |",
		"| main.hr.salaries | 1 |",
		"| anonymous |  | audit.modify\\_attempt |  | 1 |",
		"### New actors: 3",
		"| user:dave | 0 | 11 |",
		"## What this report does not show yet",
		"Groups and departments",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q\n%s", want, out)
		}
	}

	var empty bytes.Buffer
	r, _ = Build(ctx, fake{}, Options{To: week})
	if err := r.Markdown(&empty); err != nil {
		t.Fatal(err)
	}
	if strings.Count(empty.String(), "None in this period.") != 6 {
		t.Fatalf("an empty log gives a report that says so in every table:\n%s", empty.String())
	}
}

// Names in the log come from callers. They must not be able to shape the report.
func TestNamesFromTheLogCannotBreakTheReport(t *testing.T) {
	hostile := "x|y\n# Heading [link](http://evil.example) `code` <b>"
	r, err := Build(ctx, fake{events: []Event{
		ev(1, "unknown:"+hostile, "gateway.Select", hostile, "deny"),
		ev(7*24+1, "user:alice", "mcp.query", "o", "allow"),
	}}, Options{To: week})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := r.Markdown(&b); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(b.String(), "\n") {
		if !strings.Contains(line, "evil") {
			continue
		}
		if strings.HasPrefix(line, "#") || strings.Contains(line, "](") || strings.Contains(line, " | y") || strings.Contains(line, "<b>") || strings.Contains(line, " `code`") {
			t.Fatalf("a name from the log shaped the report: %q", line)
		}
	}
	if got := cell(strings.Repeat("a", 500)); len(got) > 170 {
		t.Fatalf("a long name is cut: %d bytes", len(got))
	}
	if cell("") != "" || cell("main.sales.orders") != "main.sales.orders" || cell("user:alice") != "user:alice" {
		t.Fatal("ordinary names are left as they are")
	}
}

type failing struct{ after int }

func (f *failing) Write(p []byte) (int, error) {
	if f.after <= 0 {
		return 0, errors.New("disk full")
	}
	f.after--
	return len(p), nil
}

func TestRenderingReportsWriteErrors(t *testing.T) {
	r, _ := Build(ctx, fake{events: []Event{ev(1, "user:a", "mcp.query", "o", "allow")}}, Options{To: week})
	if err := r.Markdown(&failing{after: 3}); err == nil {
		t.Fatal("a failed write must be reported")
	}
	if err := r.JSON(&failing{}); err == nil {
		t.Fatal("a failed write must be reported")
	}
}

func TestJSONHoldsTheSameReport(t *testing.T) {
	r, err := Build(ctx, fake{events: []Event{
		ev(1, "user:dave", "gateway.Select", "main.hr.salaries", "deny"),
		ev(7*24+1, "user:alice", "mcp.query", "o", "allow"),
	}}, Options{To: week})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := r.JSON(&b); err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(b.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if back.Records != 1 || len(back.Refusals) != 1 || back.Refusals[0].Actor != "user:dave" || back.NewActors.Total != 1 || len(back.NotInThisStage) == 0 {
		t.Fatalf("round trip: %+v", back)
	}
	if !strings.Contains(b.String(), `"unknown_callers": []`) {
		t.Fatal("empty tables are empty lists, not null")
	}
}
