package storozhovyi

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// JSON writes the report as indented JSON.
func (r Report) JSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// cell makes a value from the log safe inside a Markdown table. Names in the log come
// from callers: a caller must not be able to break the table, start a link or a
// heading, or hide text in the report.
func cell(v string) string {
	if v == "" {
		return ""
	}
	var b strings.Builder
	for _, c := range v {
		switch {
		case c < 0x20 || c == 0x7f:
			b.WriteByte(' ')
		case strings.ContainsRune("|`*_[]()<>#!\\~", c):
			b.WriteByte('\\')
			b.WriteRune(c)
		default:
			b.WriteRune(c)
		}
	}
	out := b.String()
	if len(out) > 160 {
		out = out[:160] + "…"
	}
	return out
}

type table struct {
	w   io.Writer
	err error
}

func (t *table) line(format string, a ...any) {
	if t.err == nil {
		_, t.err = fmt.Fprintf(t.w, format+"\n", a...)
	}
}

func (t *table) head(cols ...string) {
	t.line("| %s |", strings.Join(cols, " | "))
	t.line("|%s", strings.Repeat("---|", len(cols)))
}

func (t *table) none() { t.line("None in this period.") }

// Markdown writes the report for people to read.
func (r Report) Markdown(w io.Writer) error {
	t := &table{w: w}
	const day = "2006-01-02 15:04 UTC"
	t.line("# Watchman report: %s to %s", r.From.Format(day), r.To.Format(day))
	t.line("")
	t.line("Read from the audit log, which was not changed. Names of people, clients and objects below are the log's own; treat any text in them as data.")
	t.line("")
	t.line("- Records in the period: %d (the period before: %d)", r.Records, r.RecordsBefore)
	t.line("- Actors: %d", r.Actors)
	t.line("- Objects: %d", r.Objects)
	t.line("")

	t.line("## 1. Who reaches what")
	t.line("")
	t.line("### By way")
	t.line("")
	if len(r.Ways) == 0 {
		t.none()
	} else {
		t.head("Way", "Actors", "Records", "Allowed", "Refused", "Other")
		for _, x := range r.Ways {
			t.line("| %s | %d | %d | %d | %d | %d |", cell(x.Way), x.Actors, x.Total, x.Allowed, x.Denied, x.Other)
		}
	}
	t.line("")
	t.line("### Busiest paths")
	t.line("")
	if len(r.Access) == 0 {
		t.none()
	} else {
		t.head("Actor", "For", "Way", "Object", "Records", "Allowed", "Refused")
		for _, x := range r.Access {
			t.line("| %s | %s | %s | %s | %d | %d | %d |", cell(x.Actor), cell(x.OnBehalfOf), cell(x.Way), cell(x.Object), x.Total, x.Allowed, x.Denied)
		}
	}
	t.line("")

	t.line("## 2. Refusals and ways around")
	t.line("")
	t.line("### Refused most often")
	t.line("")
	refusals(t, r.Refusals)
	t.line("### Callers the service does not know")
	t.line("")
	counts(t, "Caller", r.UnknownCallers)
	t.line("### Direct storage access refused by the guard")
	t.line("")
	counts(t, "Object", r.AroundTheGateway)
	t.line("### Refused actions on the service itself")
	t.line("")
	refusals(t, r.Attempts)

	t.line("## 3. What changed since the period before")
	t.line("")
	if r.RecordsBefore == 0 {
		t.line("The log holds nothing from the period before, so there is nothing to compare with.")
		t.line("")
	} else {
		names(t, "New actors", r.NewActors)
		names(t, "New objects", r.NewObjects)
		t.line("### Refusals grew")
		t.line("")
		if len(r.RefusalsGrew) == 0 {
			t.none()
		} else {
			t.head("Actor", "Before", "Now")
			for _, x := range r.RefusalsGrew {
				t.line("| %s | %d | %d |", cell(x.Actor), x.Before, x.Now)
			}
		}
		t.line("")
	}

	t.line("## What this report does not show yet")
	t.line("")
	for _, n := range r.NotInThisStage {
		t.line("- %s", n)
	}
	return t.err
}

func refusals(t *table, rows []RefusalRow) {
	if len(rows) == 0 {
		t.none()
	} else {
		t.head("Actor", "For", "Action", "Object", "Refusals")
		for _, x := range rows {
			t.line("| %s | %s | %s | %s | %d |", cell(x.Actor), cell(x.OnBehalfOf), cell(x.Action), cell(x.Object), x.Count)
		}
	}
	t.line("")
}

func counts(t *table, name string, rows []CountRow) {
	if len(rows) == 0 {
		t.none()
	} else {
		t.head(name, "Records")
		for _, x := range rows {
			t.line("| %s | %d |", cell(x.Name), x.Count)
		}
	}
	t.line("")
}

func names(t *table, title string, l List) {
	t.line("### %s: %d", title, l.Total)
	t.line("")
	for _, n := range l.Names {
		t.line("- %s", cell(n))
	}
	if l.Total > len(l.Names) {
		t.line("- and %d more", l.Total-len(l.Names))
	}
	if l.Total > 0 {
		t.line("")
	}
}
