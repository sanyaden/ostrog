// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package uploads

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sort"

	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/model"
)

// Listed is an uploaded file in the list of files: its facts, what the catalog says
// about it now, and what the person who asked may do with it.
type Listed struct {
	File
	DataClass   string            `json:"data_class"`
	Description string            `json:"description,omitempty"`
	Tags        map[string]string `json:"tags,omitempty"`
	OwnedBy     string            `json:"owned_by"`
	Kind        string            `json:"kind"`
	Readable    bool              `json:"readable"`
	MayEdit     bool              `json:"may_edit"`
	MayDelete   bool              `json:"may_delete"`
	// DeleteWaits says that a deletion by this person waits for security.
	DeleteWaits bool `json:"delete_waits,omitempty"`
}

// List returns the uploaded files p may see, sorted by name. The listing is on record.
func (s *Service) List(ctx context.Context, p model.Principal) ([]Listed, error) {
	files, err := s.live(ctx)
	if err != nil {
		return nil, err
	}
	files = append(files, s.remoteFiles()...)
	sort.Slice(files, func(i, j int) bool { return files[i].Object < files[j].Object })
	out := []Listed{}
	security := p.InGroup(s.Authz.Objects.SecurityGroup())
	for _, f := range files {
		res, ok := s.Authz.Browse(p, f.Object)
		if !ok {
			continue
		}
		l := Listed{File: f, DataClass: res.DataClass, Description: res.Comment, Tags: res.Tags, OwnedBy: s.ownerOf(f.Object, f.Owner), Kind: KindOf(f.FileName), MayEdit: s.mayEdit(p, f.Object),
			Readable: s.MayRead(p, f.Object), MayDelete: s.mayDelete(p, f.Object, f.Owner)}
		if f.Source != "" {
			l.MayEdit, l.MayDelete = false, false // the bucket is only read
			l.OwnedBy = s.nearestOwner(f.Object)
		}
		l.DeleteWaits = l.MayDelete && !security && s.Protected(res.DataClass)
		out = append(out, l)
	}
	if err := s.record(ctx, "upload.list", p, "", "allow", ""); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Service) nearestOwner(object string) string {
	for _, a := range model.Ancestors(object) {
		if o := s.Authz.Grants.Owner(a); o != "" {
			return o
		}
	}
	return ""
}

// Schemas lists the schemas p may add files to, from the names given.
func (s *Service) Schemas(p model.Principal, known []string) []string {
	out := []string{}
	if p.Kind != model.KindUser || p.OnBehalfOf != nil {
		return out
	}
	for _, name := range known {
		if s.Authz.Grants.Has(p, grants.CreateVolume, name) {
			out = append(out, name)
		}
	}
	return out
}

// Limits of a preview.
const (
	PreviewBytes   = 64 << 10
	PreviewRows    = 50
	PreviewColumns = 50
)

// Preview is the beginning of a file, for a person to see what is in it.
type Preview struct {
	// Kind is "table", "text", "image" or "pdf" for a file the browser shows by itself, or
	// "none" for one whose beginning says nothing to a person.
	Kind    string     `json:"kind"`
	Columns []string   `json:"columns,omitempty"`
	Rows    [][]string `json:"rows,omitempty"`
	Text    string     `json:"text,omitempty"`
	// Truncated says that the file holds more than is shown.
	Truncated bool `json:"truncated,omitempty"`
}

var textExtensions = []string{"txt", "md", "json", "jsonl", "yaml", "yml", "xml", "log", "sql", "py", "ipynb"}

// Preview returns the beginning of a file to a person who may read it. It is a read of
// the data: the same decision as for the download, on record before anything is shown.
func (s *Service) Preview(ctx context.Context, p model.Principal, object string) (Preview, error) {
	f, err := s.Get(ctx, p, object)
	if err != nil {
		return Preview{}, err
	}
	allowed := s.MayRead(p, object)
	decision := "deny"
	if allowed {
		decision = "allow"
	}
	if err := s.record(ctx, "upload.preview", p, object, decision, ""); err != nil {
		return Preview{}, err
	}
	if !allowed {
		return Preview{}, ErrDenied
	}
	ext := extOf(f.FileName)
	switch {
	case inline[ext] != "":
		return Preview{Kind: map[bool]string{true: "pdf", false: "image"}[ext == "pdf"]}, nil
	case ext != "csv" && ext != "tsv" && ext != "xlsx" && ext != "parquet" && !contains(textExtensions, ext):
		return Preview{Kind: "none"}, nil
	}
	body, _, err := s.open(ctx, f)
	if err != nil {
		return Preview{}, err
	}
	defer func() { _ = body.Close() }()
	if !contains(textExtensions, ext) {
		t, err := look(ext, body, PreviewRows)
		if err != nil {
			return Preview{Kind: "none"}, nil // not what its name says
		}
		out := Preview{Kind: "table", Rows: [][]string{}, Truncated: t.more || len(t.columns) > PreviewColumns}
		for _, c := range t.columns {
			out.Columns = append(out.Columns, c.Name)
		}
		out.Columns = clipRow(out.Columns)
		for _, r := range t.rows {
			out.Rows = append(out.Rows, clipRow(r))
		}
		return out, nil
	}
	raw, cut, err := beginning(body)
	if err != nil {
		return Preview{Kind: "none"}, nil
	}
	return Preview{Kind: "text", Text: string(raw), Truncated: cut}, nil
}

func clipRow(row []string) []string {
	if len(row) > PreviewColumns {
		return row[:PreviewColumns]
	}
	return row
}

// inline are the types the browser may show by itself, with what they are sent as.
var inline = map[string]string{"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "gif": "image/gif", "webp": "image/webp", "pdf": "application/pdf"}

// ErrNotShown is returned for a file that is not shown in the browser.
var ErrNotShown = errors.New("a file of this type is not shown in the browser")

// OpenInline returns an image or a PDF to be shown in the page, to a person who may read
// it. What is sent is decided by the first bytes of the file, not by its name.
func (s *Service) OpenInline(ctx context.Context, p model.Principal, object string) (File, string, io.ReadCloser, error) {
	f, err := s.Get(ctx, p, object)
	if err != nil {
		return File{}, "", nil, err
	}
	mime := inline[extOf(f.FileName)]
	if mime == "" {
		return File{}, "", nil, ErrNotShown
	}
	decision := map[bool]string{true: "allow", false: "deny"}[s.MayRead(p, object)]
	if err := s.record(ctx, "upload.view", p, object, decision, ""); err != nil {
		return File{}, "", nil, err
	}
	if decision == "deny" {
		return File{}, "", nil, ErrDenied
	}
	body, size, err := s.open(ctx, f)
	if err != nil {
		return File{}, "", nil, err
	}
	f.Size = size
	head := make([]byte, 512)
	n, err := io.ReadFull(body, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		_ = body.Close()
		return File{}, "", nil, err
	}
	if http.DetectContentType(head[:n]) != mime {
		_ = body.Close()
		return File{}, "", nil, ErrNotShown
	}
	return f, mime, struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head[:n]), body), body}, nil
}
