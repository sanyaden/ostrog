// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package brain

import (
	"context"
	"errors"
	"time"

	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/uploads"
)

// How much of a file's text one call returns, in characters.
const (
	DefaultFileChars = 20000
	MaxFileChars     = 50000
)

// FileText is a part of what a file says.
type FileText struct {
	Name     string `json:"name"`
	FileName string `json:"file_name"`
	Text     string `json:"text"`
	Offset   int    `json:"offset"`
	Total    int    `json:"total_chars"`
	// Next is the offset of the part that follows; absent at the end.
	Next int `json:"next_offset,omitempty"`
	// Truncated says that the file holds more than can be read here, whatever the offset.
	Truncated bool   `json:"truncated,omitempty"`
	Note      string `json:"note,omitempty"`
}

// ReadFile returns a part of a file's text, to a caller who may read the file. The text
// leaves only if the call is on record.
func (s *Service) ReadFile(ctx context.Context, c Caller, name string, offset, limit int) (FileText, error) {
	start := time.Now()
	if limit <= 0 {
		limit = DefaultFileChars
	}
	limit = min(limit, MaxFileChars)
	offset = max(offset, 0)
	refuse := func(object, decision, reason string, answer error) (FileText, error) {
		if err := s.Record(ctx, c, "read_file", object, decision, start, map[string]any{"reason": clip(reason, 500)}); err != nil {
			return FileText{}, err
		}
		return FileText{}, answer
	}
	res, ok := s.Authz.Browse(c.Principal, name)
	if !ok {
		object := name
		if !model.ValidName(name, 3, 3) {
			object = "(invalid name)"
		}
		return refuse(object, "deny", ErrNotFound.Error(), ErrNotFound)
	}
	if s.Files == nil || res.Type != uploads.TypeFile {
		err := errors.New("this object is not a file; read tables with the query tool")
		return refuse(name, "deny", err.Error(), err)
	}
	f, err := s.Files.Get(ctx, c.Principal, name)
	if err != nil {
		return refuse(name, "error", err.Error(), fileError(err))
	}
	t, err := s.Files.Text(ctx, c.Principal, name)
	if err != nil {
		decision := "error"
		if errors.Is(err, uploads.ErrDenied) {
			decision = "deny"
		}
		return refuse(name, decision, err.Error(), fileError(err))
	}
	text := []rune(t.Text)
	out := FileText{Name: name, FileName: f.FileName, Offset: offset, Total: len(text), Truncated: t.Truncated, Note: t.Note}
	from := min(offset, len(text))
	to := min(from+limit, len(text))
	out.Text = string(text[from:to])
	if to < len(text) {
		out.Next = to
	}
	if err := s.Record(ctx, c, "read_file", name, "allow", start, map[string]any{"offset": offset, "chars": to - from, "total_chars": len(text)}); err != nil {
		return FileText{}, err
	}
	return out, nil
}

// fileError is what an agent is told: why, when it can do something about it, and nothing
// about the store when the store is what failed.
func fileError(err error) error {
	for _, known := range []error{uploads.ErrNotFound, uploads.ErrDenied, uploads.ErrNoText} {
		if errors.Is(err, known) {
			return err
		}
	}
	return errors.New("the file is unavailable now; try again later")
}
