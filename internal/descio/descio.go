// Package descio exports the descriptions of a schema's objects and columns as CSV and
// imports a CSV of the same shape, first as a trial run that writes nothing.
package descio

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/changereq"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/tags"
)

// Columns of the file. An object's own description has an empty column cell.
const (
	ColObject      = "object"
	ColColumn      = "column"
	ColDescription = "description"
)

// Default limits of an import.
const (
	DefaultMaxBytes = 1 << 20
	DefaultMaxRows  = 5000
)

// Outcomes of a row. A trial run uses the first group, a real import the second;
// "same" and "refused" are shared.
const (
	WouldChange = "would_change" // trial: the description would change at once
	WouldWait   = "would_wait"   // trial: the change would wait for approval
	Changed     = "changed"      // real: the description was changed
	Waiting     = "waiting"      // real: a change request was opened
	Same        = "same"         // the object already has this description
	Refused     = "refused"      // nothing is done; Reason says why
)

// Reasons a row is refused.
const (
	ReasonNotFound    = "not_found"    // no such object, or the person may not see it: the same answer
	ReasonNeedsModify = "needs_modify" // the person may see the object but not change it
	ReasonNoColumn    = "no_column"    // the object has no such column
	ReasonTooLong     = "too_long"     // the description is over the limit
	ReasonRule        = "rule"         // a change rule refuses the change
	ReasonRepeated    = "repeated"     // an earlier row of the file names the same object and column
	ReasonNoObject    = "no_object"    // the row names no object
)

// Row is the outcome of one row of the file.
type Row struct {
	Line     int    `json:"line"`
	Object   string `json:"object"`
	Column   string `json:"column,omitempty"`
	Outcome  string `json:"outcome"`
	Reason   string `json:"reason,omitempty"`
	Approver string `json:"approver,omitempty"`
}

// Result is the answer to an import.
type Result struct {
	Trial bool  `json:"trial"`
	Rows  []Row `json:"rows"`
	// Ignored lists the columns of the file that an import never reads: an import
	// changes descriptions only.
	Ignored []string       `json:"ignored_columns"`
	Counts  map[string]int `json:"counts"`
}

// Errors a caller can tell apart.
var (
	ErrNotFound = errors.New("there is no such schema, or you may not see it")
	ErrTooLarge = errors.New("the file is over the limit")
	ErrFormat   = errors.New("the file is not a CSV of descriptions")
)

// Service exports and imports descriptions.
type Service struct {
	Authz    *authz.Authorizer
	Requests *changereq.Service
	MaxBytes int64
	MaxRows  int
	// Record writes an audit record.
	Record func(action, actor, object, decision, detail string)
}

func (s *Service) record(action string, p model.Principal, object, decision, detail string) {
	if s.Record != nil {
		s.Record(action, p.Ref(), object, decision, detail)
	}
}

// Limits returns the limits in force.
func (s *Service) Limits() (maxBytes int64, maxRows int) {
	maxBytes, maxRows = s.MaxBytes, s.MaxRows
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	if maxRows <= 0 {
		maxRows = DefaultMaxRows
	}
	return maxBytes, maxRows
}

// A spreadsheet runs a cell that starts with one of these as a formula. An export puts
// an apostrophe in front; an import takes that apostrophe off again.
func risky(s string) bool {
	return s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0]))
}

func guard(s string) string {
	if risky(s) || strings.HasPrefix(s, "'") {
		return "'" + s
	}
	return s
}

func unguard(s string) string {
	if strings.HasPrefix(s, "'") && (risky(s[1:]) || strings.HasPrefix(s[1:], "'")) {
		return s[1:]
	}
	return s
}

// Export writes the descriptions of the schema's objects that p may see, and of their
// columns, as CSV. A masked column, and every column of an object p may not read, is
// listed without its description, exactly as on the object's page.
func (s *Service) Export(p model.Principal, schema string, w io.Writer) error {
	if !model.ValidName(schema, 2, 2) || !s.Authz.BrowseSchema(p, schema) {
		return ErrNotFound
	}
	out := csv.NewWriter(w)
	_ = out.Write([]string{ColObject, ColColumn, ColDescription})
	n := 0
	for _, res := range s.Authz.Objects.List() {
		c, sch, _ := model.SplitName(res.Name)
		if c+"."+sch != schema {
			continue
		}
		if _, ok := s.Authz.Browse(p, res.Name); !ok {
			continue
		}
		n++
		_ = out.Write([]string{res.Name, "", guard(res.Comment)})
		_, d := s.Authz.Read(p, res.Name, nil)
		for _, col := range res.Columns {
			text := col.Comment
			if _, masked := d.Masks[col.Name]; masked || !d.Allow {
				text = ""
			}
			_ = out.Write([]string{res.Name, col.Name, guard(text)})
		}
	}
	out.Flush()
	if err := out.Error(); err != nil {
		return err
	}
	s.record("descriptions.export", p, schema, "allow", fmt.Sprintf("%d objects", n))
	return nil
}

type line struct {
	n                    int
	object, column, text string
}

// parse reads the whole file before anything is done with it.
func (s *Service) parse(src []byte) ([]line, []string, error) {
	maxBytes, maxRows := s.Limits()
	if int64(len(src)) > maxBytes {
		return nil, nil, fmt.Errorf("%w: at most %d bytes", ErrTooLarge, maxBytes)
	}
	if !utf8.Valid(src) {
		return nil, nil, fmt.Errorf("%w: it is not UTF-8 text", ErrFormat)
	}
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(src, []byte("\xef\xbb\xbf"))))
	r.FieldsPerRecord = -1
	type record struct {
		line  int
		cells []string
	}
	var head []string
	var records []record
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrFormat, err)
		}
		if head == nil {
			head = rec
			continue
		}
		if len(records) == maxRows {
			return nil, nil, fmt.Errorf("%w: at most %d rows", ErrTooLarge, maxRows)
		}
		n, _ := r.FieldPos(0)
		records = append(records, record{line: n, cells: rec})
	}
	if head == nil {
		return nil, nil, fmt.Errorf("%w: the first row must name the columns", ErrFormat)
	}
	at := map[string]int{}
	var ignored []string
	for i, h := range head {
		h = strings.ToLower(strings.TrimSpace(h))
		switch h {
		case ColObject, ColColumn, ColDescription:
			if _, twice := at[h]; twice {
				return nil, nil, fmt.Errorf("%w: the column %q appears twice", ErrFormat, h)
			}
			at[h] = i
		default:
			if h != "" {
				ignored = append(ignored, h)
			}
		}
	}
	if _, ok := at[ColObject]; !ok {
		return nil, nil, fmt.Errorf("%w: there is no %q column", ErrFormat, ColObject)
	}
	if _, ok := at[ColDescription]; !ok {
		return nil, nil, fmt.Errorf("%w: there is no %q column", ErrFormat, ColDescription)
	}
	cell := func(rec []string, name string) string {
		i, ok := at[name]
		if !ok || i >= len(rec) {
			return ""
		}
		return rec[i]
	}
	lines := make([]line, 0, len(records))
	for _, rec := range records {
		lines = append(lines, line{n: rec.line, object: strings.TrimSpace(cell(rec.cells, ColObject)), column: strings.TrimSpace(cell(rec.cells, ColColumn)),
			text: unguard(strings.TrimSpace(cell(rec.cells, ColDescription)))})
	}
	sort.Strings(ignored)
	if ignored == nil {
		ignored = []string{}
	}
	return lines, ignored, nil
}

// check decides a row without changing anything.
func (s *Service) check(p model.Principal, l line, seen map[string]bool) Row {
	row := Row{Line: l.n, Object: l.object, Column: l.column, Outcome: Refused}
	if l.object == "" {
		row.Reason = ReasonNoObject
		return row
	}
	// An object that does not exist and one the person may not see get the same answer.
	if _, ok := s.Authz.Browse(p, l.object); !ok {
		row.Reason = ReasonNotFound
		return row
	}
	key := l.object + "\x00" + l.column
	if seen[key] {
		row.Reason = ReasonRepeated
		return row
	}
	seen[key] = true
	outcome, approver, err := s.Requests.Preview(p, l.object, l.column, l.text)
	switch {
	case errors.Is(err, authz.ErrForbidden):
		row.Reason = ReasonNeedsModify
	case errors.Is(err, tags.ErrNoColumn):
		row.Reason = ReasonNoColumn
	case err != nil:
		row.Reason = ReasonTooLong
	case outcome == "same":
		row.Outcome = Same
	case outcome == "refuse":
		row.Reason = ReasonRule
	case outcome == "wait":
		row.Outcome, row.Approver = WouldWait, approver
	default:
		row.Outcome = WouldChange
	}
	return row
}

// Import reads a CSV of descriptions. A trial run writes nothing and says what each row
// would do. A real import applies the rows the person may change, each as its own
// audited change with its own version, and reports the others without stopping. It
// changes descriptions only. If a change cannot be stored, the import stops with the
// error and the rows after it are not applied.
func (s *Service) Import(ctx context.Context, p model.Principal, src []byte, trial bool) (Result, error) {
	lines, ignored, err := s.parse(src)
	if err != nil {
		return Result{}, err
	}
	res := Result{Trial: trial, Rows: make([]Row, 0, len(lines)), Ignored: ignored, Counts: map[string]int{}}
	seen := map[string]bool{}
	for _, l := range lines {
		row := s.check(p, l, seen)
		if !trial && (row.Outcome == WouldChange || row.Outcome == WouldWait) {
			var saved changereq.Saved
			if l.column == "" {
				saved, err = s.Requests.Edit(ctx, p, l.object, &l.text, nil)
			} else {
				saved, err = s.Requests.DescribeColumn(ctx, p, l.object, l.column, l.text)
			}
			switch {
			case errors.Is(err, changereq.ErrRefused):
				row.Outcome, row.Reason, row.Approver = Refused, ReasonRule, ""
			case errors.Is(err, authz.ErrForbidden):
				row.Outcome, row.Reason, row.Approver = Refused, ReasonNeedsModify, ""
			case err != nil:
				return res, err
			case len(saved.Waiting) > 0:
				row.Outcome = Waiting
			case saved.Changed:
				row.Outcome = Changed
			default:
				row.Outcome, row.Approver = Same, ""
			}
		}
		res.Rows = append(res.Rows, row)
		res.Counts[row.Outcome]++
	}
	kind := "import"
	if trial {
		kind = "trial import"
	}
	s.record("descriptions.import", p, "", "allow", fmt.Sprintf("%s of %d rows: %d changed, %d waiting, %d refused", kind, len(lines), res.Counts[Changed], res.Counts[Waiting], res.Counts[Refused]))
	return res, nil
}
