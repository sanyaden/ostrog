// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"

	"github.com/sanyaden/ostrog/internal/uploads"
)

// fileFailed answers for a file operation that failed. It reports false when err is nil.
func fileFailed(w http.ResponseWriter, err error) bool {
	var tooLarge *http.MaxBytesError
	switch {
	case err == nil:
		return false
	case errors.Is(err, uploads.ErrNotFound):
		fail(w, http.StatusNotFound, err.Error())
	case errors.Is(err, uploads.ErrDenied), errors.Is(err, uploads.ErrNotEditor), errors.Is(err, uploads.ErrReadOnly):
		fail(w, http.StatusForbidden, err.Error())
	case errors.Is(err, uploads.ErrNotShown):
		fail(w, http.StatusUnsupportedMediaType, err.Error())
	case errors.Is(err, uploads.ErrInvalid):
		fail(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, uploads.ErrTooLarge), errors.As(err, &tooLarge):
		fail(w, http.StatusRequestEntityTooLarge, "the file is over the size limit")
	case errors.Is(err, uploads.ErrChanged):
		fail(w, http.StatusConflict, err.Error())
	case errors.Is(err, uploads.ErrNoVersions):
		fail(w, http.StatusServiceUnavailable, err.Error())
	default:
		slog.Error("a file operation failed", "err", err)
		fail(w, http.StatusServiceUnavailable, "nothing was done: the file or its record is unavailable")
	}
	return true
}

func (s *Server) noUploads(w http.ResponseWriter) bool {
	if s.RT.Uploads == nil {
		fail(w, http.StatusNotFound, uploads.ErrNotFound.Error())
		return true
	}
	return false
}

// viewFile sends an image or a PDF for the page to show. The page may frame it; nothing
// in it may load or run anything.
func (s *Server) viewFile(w http.ResponseWriter, r *http.Request) {
	if s.noUploads(w) {
		return
	}
	f, kind, body, err := s.RT.Uploads.OpenInline(r.Context(), principalFrom(r), r.PathValue("name"))
	if fileFailed(w, err) {
		return
	}
	defer func() { _ = body.Close() }()
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Content-Length", strconv.FormatInt(f.Size, 10))
	w.Header().Set("Content-Disposition", mime.FormatMediaType("inline", map[string]string{"filename": f.FileName}))
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; frame-ancestors 'self'")
	_, _ = io.Copy(w, body)
}

func (s *Server) moveFile(w http.ResponseWriter, r *http.Request) {
	if s.noUploads(w) {
		return
	}
	var req struct {
		Folder *string `json:"folder"`
	}
	if !readJSON(w, r, 1<<12, &req) {
		return
	}
	if req.Folder == nil {
		fail(w, http.StatusBadRequest, "name the folder")
		return
	}
	f, err := s.RT.Uploads.Move(r.Context(), principalFrom(r), r.PathValue("name"), *req.Folder)
	if !fileFailed(w, err) {
		writeJSON(w, http.StatusOK, f)
	}
}

// replaceFile takes new contents for a file as the request body.
func (s *Server) replaceFile(w http.ResponseWriter, r *http.Request) {
	if s.noUploads(w) {
		return
	}
	maxBytes, _ := s.RT.Uploads.Limits()
	f, err := s.RT.Uploads.Replace(r.Context(), principalFrom(r), r.PathValue("name"), r.URL.Query().Get("file"), http.MaxBytesReader(w, r.Body, maxBytes+1))
	if !fileFailed(w, err) {
		writeJSON(w, http.StatusOK, f)
	}
}

func (s *Server) fileContents(w http.ResponseWriter, r *http.Request) {
	if s.noUploads(w) {
		return
	}
	list, err := s.RT.Uploads.Contents(r.Context(), principalFrom(r), r.PathValue("name"))
	if !fileFailed(w, err) {
		writeJSON(w, http.StatusOK, map[string]any{"contents": list})
	}
}

func (s *Server) downloadVersion(w http.ResponseWriter, r *http.Request, version string) {
	n, err := strconv.Atoi(version)
	if err != nil || n < 1 {
		fail(w, http.StatusBadRequest, "version must be a number")
		return
	}
	c, body, err := s.RT.Uploads.OpenVersion(r.Context(), principalFrom(r), r.PathValue("name"), n)
	if fileFailed(w, err) {
		return
	}
	defer func() { _ = body.Close() }()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(c.Size, 10))
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": c.FileName}))
	_, _ = io.Copy(w, body)
}
