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
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/sanyaden/ostrog/internal/model"
)

// Limits of reading a file as text.
const (
	maxTextBytes = 4 << 20 // of text taken from one file
	maxTextRows  = 5000    // of a spreadsheet or a Parquet file
)

// documentTurn bounds how many documents are held in memory at once.
var documentTurn = make(chan struct{}, 2)

// ErrNoText is returned for a file whose text cannot be read here.
var ErrNoText = errors.New("this file cannot be read as text")

// Text is what a file says, for a reader that takes text only.
type Text struct {
	Text string
	// Truncated says that the file holds more than Text.
	Truncated bool
	// Note says what a reader should know about Text; empty when there is nothing.
	Note string
}

// Text returns the contents of a file as text, to a caller who may read the file: the same
// decision as for a download. It writes no audit record. The caller does, before the text
// goes anywhere, because only it knows for whom an agent reads.
func (s *Service) Text(ctx context.Context, p model.Principal, object string) (Text, error) {
	f, err := s.Get(ctx, p, object)
	if err != nil {
		return Text{}, err
	}
	if !s.MayRead(p, object) {
		return Text{}, ErrDenied
	}
	ext := extOf(f.FileName)
	plain := ext == "csv" || ext == "tsv" || contains(textExtensions, ext)
	if !plain && !contains([]string{"pdf", "docx", "pptx", "odt", "xlsx", "parquet"}, ext) {
		return Text{}, fmt.Errorf("%w: its type is %q", ErrNoText, ext)
	}
	if !plain {
		select {
		case documentTurn <- struct{}{}:
			defer func() { <-documentTurn }()
		case <-ctx.Done():
			return Text{}, ctx.Err()
		}
	}
	body, _, err := s.open(ctx, f)
	if err != nil {
		return Text{}, err
	}
	defer func() { _ = body.Close() }()
	limit := int64(maxLook)
	if plain {
		limit = maxTextBytes
	}
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return Text{}, err
	}
	cut := int64(len(raw)) > limit
	if cut && !plain {
		return Text{}, fmt.Errorf("%w: it is over %d MB", ErrNoText, maxLook>>20)
	}
	var out Text
	switch {
	case plain:
		out, err = plainText(raw[:min(int64(len(raw)), limit)], cut)
	case ext == "pdf":
		out.Text, out.Truncated, err = pdfText(ctx, raw, maxTextBytes)
		if err == nil && out.Text == "" {
			out.Note = "The PDF holds no text. It is probably a scan, and text in pictures is not recognised."
		}
	case ext == "xlsx" || ext == "parquet":
		out, err = tableText(ext, raw)
	default:
		out.Text, out.Truncated, err = officeText(ext, raw, maxTextBytes)
	}
	if err != nil {
		if ctx.Err() != nil {
			return Text{}, ctx.Err()
		}
		return Text{}, fmt.Errorf("%w: %w", ErrNoText, err)
	}
	return out, nil
}

func plainText(raw []byte, cut bool) (Text, error) {
	if cut {
		for i := 0; i < utf8.UTFMax && len(raw) > 0 && !utf8.Valid(raw); i++ {
			raw = raw[:len(raw)-1]
		}
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return Text{}, errors.New("it is not text in UTF-8")
	}
	return Text{Text: string(raw), Truncated: cut}, nil
}

// tableText writes the first rows of a table file as CSV.
func tableText(ext string, raw []byte) (Text, error) {
	t, err := look(ext, bytes.NewReader(raw), maxTextRows)
	if err != nil {
		return Text{}, err
	}
	var b strings.Builder
	w := csv.NewWriter(&b)
	head := make([]string, 0, len(t.columns))
	for _, c := range t.columns {
		head = append(head, c.Name)
	}
	_ = w.Write(head)
	out := Text{Truncated: t.more}
	for _, r := range t.rows {
		_ = w.Write(r)
		if w.Flush(); b.Len() >= maxTextBytes {
			out.Truncated = true
			break
		}
	}
	w.Flush()
	out.Text = b.String()
	if ext == "xlsx" {
		out.Note = "The first sheet of the workbook, as CSV. Other sheets are not read."
	}
	return out, w.Error()
}

// officeText returns the text of a Word, PowerPoint or OpenDocument text file.
func officeText(ext string, raw []byte, limit int) (string, bool, error) {
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return "", false, err
	}
	switch ext {
	case "docx":
		return markupText(z, "word/document.xml", limit)
	case "odt":
		return markupText(z, "content.xml", limit)
	}
	var slides []int
	for _, f := range z.File {
		if v, ok := strings.CutPrefix(f.Name, "ppt/slides/slide"); ok {
			if n, err := strconv.Atoi(strings.TrimSuffix(v, ".xml")); err == nil {
				slides = append(slides, n)
			}
		}
	}
	if len(slides) == 0 {
		return "", false, errors.New("not a presentation")
	}
	sort.Ints(slides)
	var out strings.Builder
	for _, n := range slides {
		if out.Len() >= limit {
			return out.String(), true, nil
		}
		t, more, err := markupText(z, fmt.Sprintf("ppt/slides/slide%d.xml", n), limit-out.Len())
		if err != nil {
			return "", false, err
		}
		fmt.Fprintf(&out, "[slide %d]\n%s\n\n", n, strings.TrimSpace(t))
		if more {
			return out.String(), true, nil
		}
	}
	return out.String(), false, nil
}

// markupText takes the words out of one part of a document. The formats name their
// elements alike: "p" is a paragraph, "tab" a tab; "t" holds the words of Word and
// PowerPoint, while OpenDocument writes them straight into its paragraphs.
func markupText(z *zip.Reader, name string, limit int) (string, bool, error) {
	f, err := z.Open(name)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = f.Close() }()
	d := xml.NewDecoder(io.LimitReader(f, maxPart))
	open := name == "content.xml"
	var out bytes.Buffer
	words := 0 // how many elements that hold words we are in
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			return out.String(), false, nil
		}
		if err != nil {
			if out.Len() > 0 {
				return out.String(), true, nil // longer than is read here, or damaged further on
			}
			return "", false, err
		}
		if out.Len() >= limit {
			return out.String(), true, nil
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "Fallback", "tracked-changes", "annotation", "pPr": // said twice, deleted, a remark, or how a paragraph looks
				if err := d.Skip(); err != nil {
					return out.String(), true, nil
				}
			case "t":
				words++
			case "p", "h":
				if open {
					words++
				}
			case "tab":
				out.WriteByte('\t')
			case "br", "cr", "line-break":
				out.WriteByte('\n')
			case "s":
				if open {
					out.WriteByte(' ')
				}
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "t":
				words--
			case "p", "h":
				if open {
					words--
				}
				out.WriteByte('\n')
			case "tc", "table-cell":
				for n := out.Len(); n > 0 && out.Bytes()[n-1] == '\n'; n-- {
					out.Truncate(n - 1) // the cells of a row stay on one line
				}
				out.WriteByte('\t')
			case "tr", "table-row":
				out.WriteByte('\n')
			}
		case xml.CharData:
			if words > 0 {
				out.Write(t)
			}
		}
	}
}
