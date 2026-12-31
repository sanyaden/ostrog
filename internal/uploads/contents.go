// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package uploads

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/parquet-go/parquet-go"

	"github.com/sanyaden/ostrog/internal/model"
)

// The kinds of file a person tells apart.
const (
	KindData     = "data"
	KindDocument = "document"
	KindImage    = "image"
	KindAudio    = "audio"
	KindVideo    = "video"
	KindArchive  = "archive"
	KindCode     = "code"
	KindOther    = "other"
)

var kinds = map[string]string{
	"csv": KindData, "tsv": KindData, "json": KindData, "jsonl": KindData, "parquet": KindData, "avro": KindData, "orc": KindData, "xlsx": KindData, "xls": KindData, "ods": KindData, "xml": KindData,
	"txt": KindDocument, "md": KindDocument, "pdf": KindDocument, "docx": KindDocument, "doc": KindDocument, "odt": KindDocument, "pptx": KindDocument, "rtf": KindDocument,
	"png": KindImage, "jpg": KindImage, "jpeg": KindImage, "webp": KindImage, "gif": KindImage, "svg": KindImage, "tif": KindImage, "tiff": KindImage,
	"mp3": KindAudio, "wav": KindAudio, "m4a": KindAudio, "ogg": KindAudio, "flac": KindAudio, "mp4": KindVideo, "mov": KindVideo, "webm": KindVideo, "mkv": KindVideo,
	"zip": KindArchive, "gz": KindArchive, "tar": KindArchive, "7z": KindArchive, "yaml": KindCode, "yml": KindCode, "sql": KindCode, "py": KindCode, "ipynb": KindCode, "log": KindCode,
}

func extOf(fileName string) string {
	return strings.ToLower(strings.TrimPrefix(filepath.Ext(fileName), "."))
}

// KindOf tells the kind of a file from its name.
func KindOf(fileName string) string {
	if k := kinds[extOf(fileName)]; k != "" {
		return k
	}
	return KindOther
}

// Limits of looking into a file.
const (
	maxLook    = 32 << 20 // a larger spreadsheet or Parquet file is not opened here
	maxPart    = 16 << 20 // one part of a spreadsheet, unpacked
	maxColumns = 200
)

// sheet is the beginning of a file that holds a table.
type sheet struct {
	columns []model.Column
	rows    [][]string
	more    bool
}

// look reads the beginning of a table file, at most n rows. Nothing in the file is
// trusted: a file that is not what its name says is an error, never a crash.
func look(ext string, body io.Reader, n int) (out sheet, err error) {
	defer func() {
		if r := recover(); r != nil {
			out, err = sheet{}, fmt.Errorf("the file could not be read: %v", r)
		}
	}()
	switch ext {
	case "csv", "tsv":
		raw, cut, err := beginning(body)
		if err != nil {
			return sheet{}, err
		}
		return lookCSV(raw, ext == "tsv", cut, n)
	case "xlsx", "parquet":
		raw, err := io.ReadAll(io.LimitReader(body, maxLook+1))
		if err != nil {
			return sheet{}, err
		}
		if len(raw) > maxLook {
			return sheet{}, errors.New("the file is too large to look into")
		}
		if ext == "xlsx" {
			return lookXLSX(raw, n)
		}
		return lookParquet(raw, n)
	}
	return sheet{}, errors.New("not a table")
}

// beginning reads the first PreviewBytes of a text, cut between characters.
func beginning(body io.Reader) ([]byte, bool, error) {
	raw, err := io.ReadAll(io.LimitReader(body, PreviewBytes+1))
	if err != nil {
		return nil, false, err
	}
	cut := len(raw) > PreviewBytes
	if cut {
		raw = raw[:PreviewBytes]
		for i := 0; i < utf8.UTFMax && len(raw) > 0 && !utf8.Valid(raw); i++ {
			raw = raw[:len(raw)-1]
		}
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return nil, cut, errors.New("not a text")
	}
	return raw, cut, nil
}

func lookCSV(raw []byte, tabs, cut bool, n int) (sheet, error) {
	r := csv.NewReader(bytes.NewReader(raw))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	first, _, _ := bytes.Cut(raw, []byte("\n"))
	switch {
	case tabs:
		r.Comma = '\t'
	case bytes.Count(first, []byte(";")) > bytes.Count(first, []byte(",")):
		r.Comma = ';' // what spreadsheets write where the comma is the decimal mark
	}
	head, err := r.Read()
	if err != nil {
		return sheet{}, err
	}
	out := sheet{more: cut}
	for {
		row, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if cut {
				break // the last row of a cut text is not whole
			}
			return sheet{}, err
		}
		if len(out.rows) == n {
			out.more = true
			break
		}
		out.rows = append(out.rows, row)
	}
	out.columns = columnsFrom(head, out.rows)
	return out, nil
}

// columnsFrom makes columns of a header row, with a type guessed from the rows below it.
func columnsFrom(head []string, rows [][]string) []model.Column {
	out := make([]model.Column, 0, len(head))
	for i, h := range head {
		out = append(out, model.Column{Name: strings.TrimSpace(h), Type: guess(rows, i)})
	}
	return out
}

func guess(rows [][]string, i int) string {
	kind := ""
	for _, r := range rows {
		if i >= len(r) || strings.TrimSpace(r[i]) == "" {
			continue
		}
		v, now := strings.TrimSpace(r[i]), "string"
		if _, err := strconv.ParseInt(v, 10, 64); err == nil {
			now = "bigint"
		} else if _, err := strconv.ParseFloat(strings.Replace(v, ",", ".", 1), 64); err == nil {
			now = "double"
		} else if len(v) >= 10 && v[4] == '-' && v[7] == '-' {
			now = "date"
		}
		switch {
		case kind == "" || kind == now:
			kind = now
		case (kind == "bigint" && now == "double") || (kind == "double" && now == "bigint"):
			kind = "double"
		default:
			return "string"
		}
	}
	if kind == "" {
		return "string"
	}
	return kind
}

// part reads one file of a spreadsheet, and no more of it than maxPart.
func part(z *zip.Reader, name string, into any) error {
	f, err := z.Open(name)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return xml.NewDecoder(io.LimitReader(f, maxPart)).Decode(into)
}

// lookXLSX reads the first sheet of an Excel workbook.
func lookXLSX(raw []byte, n int) (sheet, error) {
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return sheet{}, err
	}
	var book struct {
		Sheets []struct {
			ID string `xml:"http://schemas.openxmlformats.org/officeDocument/2006/relationships id,attr"`
		} `xml:"sheets>sheet"`
	}
	var rels struct {
		List []struct {
			ID     string `xml:"Id,attr"`
			Target string `xml:"Target,attr"`
		} `xml:"Relationship"`
	}
	if err := part(z, "xl/workbook.xml", &book); err != nil || len(book.Sheets) == 0 {
		return sheet{}, errors.New("not an Excel workbook")
	}
	target := "worksheets/sheet1.xml"
	if part(z, "xl/_rels/workbook.xml.rels", &rels) == nil {
		for _, r := range rels.List {
			if r.ID == book.Sheets[0].ID {
				target = strings.TrimPrefix(r.Target, "/xl/")
			}
		}
	}
	type text struct {
		T    string   `xml:"t"`
		Runs []string `xml:"r>t"`
	}
	var shared struct {
		Items []text `xml:"si"`
	}
	_ = part(z, "xl/sharedStrings.xml", &shared) // a sheet of numbers has none
	f, err := z.Open(path.Clean("xl/" + target))
	if err != nil {
		return sheet{}, err
	}
	defer func() { _ = f.Close() }()
	d := xml.NewDecoder(io.LimitReader(f, maxPart))
	var out sheet
	var rows [][]string
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if len(rows) > 0 {
				out.more = true
				break // the sheet is longer than is read here
			}
			return sheet{}, err
		}
		start, ok := tok.(xml.StartElement)
		if !ok || start.Name.Local != "row" {
			continue
		}
		var row struct {
			Cells []struct {
				Ref    string `xml:"r,attr"`
				Type   string `xml:"t,attr"`
				Value  string `xml:"v"`
				Inline text   `xml:"is"`
			} `xml:"c"`
		}
		if err := d.DecodeElement(&row, &start); err != nil {
			out.more = true
			break
		}
		var line []string
		for i, c := range row.Cells {
			at := cellColumn(c.Ref, i)
			if at >= maxColumns {
				continue
			}
			for len(line) <= at {
				line = append(line, "")
			}
			switch c.Type {
			case "s":
				if k, err := strconv.Atoi(c.Value); err == nil && k >= 0 && k < len(shared.Items) {
					line[at] = shared.Items[k].T + strings.Join(shared.Items[k].Runs, "")
				}
			case "inlineStr":
				line[at] = c.Inline.T + strings.Join(c.Inline.Runs, "")
			default:
				line[at] = c.Value
			}
		}
		if len(line) == 0 && len(rows) == 0 {
			continue // empty rows above the header
		}
		if len(rows) == n+1 {
			out.more = true
			break
		}
		rows = append(rows, line)
	}
	if len(rows) == 0 {
		return sheet{}, errors.New("the sheet is empty")
	}
	out.rows = rows[1:]
	out.columns = columnsFrom(rows[0], out.rows)
	return out, nil
}

// cellColumn turns "C7" into 2; a cell without a reference follows the one before it.
func cellColumn(ref string, i int) int {
	n := 0
	for _, r := range ref {
		if r < 'A' || r > 'Z' || n > maxColumns {
			break
		}
		n = n*26 + int(r-'A') + 1
	}
	if n == 0 {
		return i
	}
	return n - 1
}

// lookParquet reads the columns and the first rows of a Parquet file.
func lookParquet(raw []byte, n int) (sheet, error) {
	f, err := parquet.OpenFile(bytes.NewReader(raw), int64(len(raw)), parquet.SkipPageIndex(true), parquet.SkipBloomFilters(true))
	if err != nil {
		return sheet{}, err
	}
	var out sheet
	at := map[int]int{} // leaf column -> column shown
	leaf := 0
	for _, c := range f.Root().Columns() {
		kind := "struct"
		leaves := 1
		if c.Leaf() {
			kind = strings.ToLower(c.Type().String())
			at[leaf] = len(out.columns)
		} else {
			leaves = countLeaves(c)
		}
		leaf += leaves
		out.columns = append(out.columns, model.Column{Name: c.Name(), Type: kind})
	}
	out.more = f.NumRows() > int64(n)
	buf := make([]parquet.Row, 16)
	for _, g := range f.RowGroups() {
		if len(out.rows) >= n {
			break
		}
		if !out.take(g, at, buf, n) {
			out.more = true // a part that cannot be read: what was read is shown
			break
		}
	}
	return out, nil
}

// take adds the rows of one group, up to n in all. It reports false when a row could not be read.
func (s *sheet) take(g parquet.RowGroup, at map[int]int, buf []parquet.Row, n int) bool {
	rows := g.Rows()
	defer func() { _ = rows.Close() }()
	for len(s.rows) < n {
		got, err := rows.ReadRows(buf)
		for _, r := range buf[:got] {
			if len(s.rows) == n {
				break
			}
			line := make([]string, len(s.columns))
			for _, v := range r {
				if i, ok := at[v.Column()]; ok && !v.IsNull() {
					line[i] = clean(v.String())
				}
			}
			s.rows = append(s.rows, line)
		}
		if err != nil || got == 0 {
			return err == nil || errors.Is(err, io.EOF)
		}
	}
	return true
}

func countLeaves(c *parquet.Column) int {
	if c.Leaf() {
		return 1
	}
	n := 0
	for _, x := range c.Columns() {
		n += countLeaves(x)
	}
	return n
}

// clean makes a value fit to show: valid text of a bounded length.
func clean(v string) string {
	v = strings.ToValidUTF8(v, "\ufffd")
	if r := []rune(v); len(r) > 500 {
		return string(r[:500]) + "…"
	}
	return v
}

// columnsOf returns the columns of a stored table file, fit for the catalog. A file
// without columns, or one that cannot be read, has none.
func (s *Service) columnsOf(ctx context.Context, fileName, key string) []model.Column {
	return s.columnsIn(ctx, File{FileName: fileName, key: key})
}

func hasColumns(fileName string) bool {
	ext := extOf(fileName)
	return ext == "csv" || ext == "tsv" || ext == "xlsx" || ext == "parquet"
}

func (s *Service) columnsIn(ctx context.Context, f File) []model.Column {
	if !hasColumns(f.FileName) {
		return nil
	}
	ext := extOf(f.FileName)
	body, _, err := s.open(ctx, f)
	if err != nil {
		return nil
	}
	defer func() { _ = body.Close() }()
	t, err := look(ext, body, PreviewRows)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []model.Column
	for _, c := range t.columns {
		c.Name = clean(c.Name)
		k := strings.ToLower(c.Name)
		if c.Name == "" || len(c.Name) > 255 || seen[k] || len(out) == maxColumns {
			continue
		}
		seen[k] = true
		out = append(out, c)
	}
	return out
}
