// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package uploads

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/model"
)

// Errors of changing a file.
var (
	ErrNotEditor = errors.New("only a person who holds MODIFY on the file may do this")
	ErrChanged   = errors.New("the file was changed at the same moment; look at it again")
	// ErrNoVersions says that the table of earlier contents is missing.
	ErrNoVersions = errors.New("new contents cannot be stored: the table upload_versions does not exist and could not be created; start ostrog once as the role that owns the audit table, then grant the service's role SELECT, INSERT and DELETE on upload_versions")
)

const folderRule = "a folder is at most 5 names with '/' between them, each up to 60 letters, digits, spaces, '.', '_' or '-'"

func validFolder(f string) bool {
	if f == "" {
		return true
	}
	parts := strings.Split(f, "/")
	if len(parts) > 5 {
		return false
	}
	for _, p := range parts {
		if p == "" || p != strings.TrimSpace(p) || strings.Trim(p, ".") == "" || len([]rune(p)) > 60 {
			return false
		}
		for _, r := range p {
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.Is(unicode.Mn, r) && !strings.ContainsRune(" ._-'’", r) {
				return false
			}
		}
	}
	return true
}

func columnText(c []model.Column) string {
	if len(c) == 0 {
		return ""
	}
	b, _ := json.Marshal(c)
	return string(b)
}

func columnsFromText(v string) []model.Column {
	var c []model.Column
	if v != "" {
		_ = json.Unmarshal([]byte(v), &c) // written by columnText
	}
	return c
}

// upgrade brings tables from before folders, columns and versions up to date. When
// nothing is missing nothing is changed, so the service can run as a role that may not
// change tables.
func (s *Service) upgrade(ctx context.Context) error {
	for _, c := range []struct{ name, def string }{{"columns", "TEXT NOT NULL DEFAULT ''"}, {"folder", "TEXT NOT NULL DEFAULT ''"}, {"version", "BIGINT NOT NULL DEFAULT 1"},
		{"changed", "TEXT NOT NULL DEFAULT ''"}, {"changed_by", "TEXT NOT NULL DEFAULT ''"}} {
		q := `SELECT count(*) > 0 FROM pragma_table_info('uploads') WHERE name = ?`
		if s.postgres {
			q = `SELECT count(*) > 0 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'uploads' AND column_name = ?`
		}
		var has bool
		if err := s.db.QueryRowContext(ctx, s.q(q), c.name).Scan(&has); err != nil {
			return fmt.Errorf("uploads: %w", err)
		}
		if has {
			continue
		}
		if _, err := s.db.ExecContext(ctx, `ALTER TABLE uploads ADD COLUMN `+c.name+` `+c.def); err != nil { // #nosec G202 -- both parts are constants above
			return fmt.Errorf("uploads: the table uploads could not be brought up to date (%w); start ostrog once as the role that owns it", err)
		}
	}
	exists := `SELECT count(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'upload_versions'`
	if s.postgres {
		exists = `SELECT to_regclass('upload_versions') IS NOT NULL`
	}
	if err := s.db.QueryRowContext(ctx, exists).Scan(&s.versions); err != nil {
		return fmt.Errorf("uploads: %w", err)
	}
	if !s.versions {
		_, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS upload_versions (object TEXT NOT NULL, version BIGINT NOT NULL, file_name TEXT NOT NULL, size BIGINT NOT NULL,
			sha256 TEXT NOT NULL, store_key TEXT NOT NULL, created TEXT NOT NULL, created_by TEXT NOT NULL, PRIMARY KEY (object, version))`)
		s.versions = err == nil
	}
	return nil
}

func (s *Service) mayEdit(p model.Principal, object string) bool {
	return p.Kind == model.KindUser && p.OnBehalfOf == nil && s.Authz.Grants.Has(p, grants.Modify, object)
}

// editable returns a file p may change, or why not. A refusal is on record.
func (s *Service) editable(ctx context.Context, p model.Principal, object, action string) (File, error) {
	f, err := s.Get(ctx, p, object)
	if err != nil {
		return File{}, err
	}
	if f.Source != "" {
		return File{}, ErrReadOnly
	}
	if !s.mayEdit(p, object) {
		if err := s.record(ctx, action+"_refused", p, object, "deny", "no MODIFY on the file"); err != nil {
			return File{}, err
		}
		return File{}, ErrNotEditor
	}
	return f, nil
}

// Move puts a file into a folder; "" is the top. The name of the object stays.
func (s *Service) Move(ctx context.Context, p model.Principal, object, folder string) (File, error) {
	if !validFolder(folder) {
		return File{}, fmt.Errorf("%w: %s", ErrInvalid, folderRule)
	}
	f, err := s.editable(ctx, p, object, "upload.move")
	if err != nil || f.Folder == folder {
		return f, err
	}
	if err := s.record(ctx, "upload.move", p, object, "allow", "/"+f.Folder+" -> /"+folder); err != nil {
		return File{}, err
	}
	if _, err := s.db.ExecContext(ctx, s.q(`UPDATE uploads SET folder = ? WHERE object = ? AND deleted = ''`), folder, object); err != nil {
		return File{}, fmt.Errorf("uploads: %w", err)
	}
	f.Folder = folder
	return f, nil
}

// Contents is one of the contents a file has had.
type Contents struct {
	Version  int       `json:"version"`
	FileName string    `json:"file_name"`
	Size     int64     `json:"size"`
	SHA256   string    `json:"sha256"`
	Created  time.Time `json:"created"`
	By       string    `json:"by"`
	Current  bool      `json:"current,omitempty"`

	key string
}

// Replace gives a file new contents, of the same type. The earlier contents are kept and
// can be downloaded. The change is on record before it is made; when the record cannot be
// written, nothing is kept.
func (s *Service) Replace(ctx context.Context, p model.Principal, object, fileName string, body io.Reader) (File, error) {
	if !s.versions {
		return File{}, ErrNoVersions
	}
	f, err := s.editable(ctx, p, object, "upload.new_version")
	if err != nil {
		return File{}, err
	}
	fileName = filepath.Base(strings.ReplaceAll(fileName, `\`, "/"))
	if extOf(fileName) != extOf(f.FileName) || len(fileName) > MaxFileName || strings.ContainsAny(fileName, "\x00\r\n\"") {
		return File{}, fmt.Errorf("%w: new contents have to be a file of the same type, .%s", ErrInvalid, extOf(f.FileName))
	}
	maxBytes, _ := s.Limits()
	old := f
	f.key, f.FileName = newKey(), fileName
	if f.Size, f.SHA256, err = s.Store.Put(ctx, f.key, body, maxBytes); err != nil {
		return File{}, err
	}
	undo := func() { _ = s.Store.Delete(context.WithoutCancel(ctx), f.key) }
	if f.SHA256 == old.SHA256 {
		undo()
		return old, nil // the same bytes are not a new version
	}
	now := s.now().UTC()
	f.columns, f.Version, f.Changed, f.ChangedBy = s.columnsOf(ctx, f.FileName, f.key), old.Version+1, &now, p.Ref()
	if err := s.record(ctx, "upload.new_version", p, object, "allow", fmt.Sprintf("version %d: %s, %d bytes, sha256 %s", f.Version, f.FileName, f.Size, f.SHA256)); err != nil {
		undo()
		return File{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		undo()
		return File{}, fmt.Errorf("uploads: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, s.q(`UPDATE uploads SET file_name = ?, size = ?, sha256 = ?, store_key = ?, columns = ?, version = ?, changed = ?, changed_by = ? WHERE object = ? AND store_key = ? AND deleted = ''`),
		f.FileName, f.Size, f.SHA256, f.key, columnText(f.columns), f.Version, now.Format(tsLayout), f.ChangedBy, object, old.key)
	if err == nil {
		if n, _ := res.RowsAffected(); n != 1 {
			err = ErrChanged
		}
	}
	if err == nil {
		was := contentsOf(old)
		_, err = tx.ExecContext(ctx, s.q(`INSERT INTO upload_versions (object, version, file_name, size, sha256, store_key, created, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`),
			object, was.Version, was.FileName, was.Size, was.SHA256, was.key, was.Created.Format(tsLayout), was.By)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		undo()
		if errors.Is(err, ErrChanged) {
			return File{}, err
		}
		return File{}, fmt.Errorf("uploads: %w", err)
	}
	if err := s.register(f); err != nil {
		return File{}, err
	}
	return f, nil
}

// contentsOf describes the contents a file has now.
func contentsOf(f File) Contents {
	c := Contents{Version: f.Version, FileName: f.FileName, Size: f.Size, SHA256: f.SHA256, Created: f.Created, By: f.Owner, Current: true, key: f.key}
	if f.Changed != nil {
		c.Created, c.By = *f.Changed, f.ChangedBy
	}
	return c
}

// Contents lists what the file has held, the newest first, for whoever may see the file.
func (s *Service) Contents(ctx context.Context, p model.Principal, object string) ([]Contents, error) {
	f, err := s.Get(ctx, p, object)
	if err != nil {
		return nil, err
	}
	out := []Contents{contentsOf(f)}
	if !s.versions || f.Source != "" {
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT version, file_name, size, sha256, store_key, created, created_by FROM upload_versions WHERE object = ? ORDER BY version DESC`), object)
	if err != nil {
		return nil, fmt.Errorf("uploads: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var c Contents
		var at string
		if err := rows.Scan(&c.Version, &c.FileName, &c.Size, &c.SHA256, &c.key, &at, &c.By); err != nil {
			return nil, fmt.Errorf("uploads: %w", err)
		}
		if c.Created, err = time.Parse(tsLayout, at); err != nil {
			return nil, fmt.Errorf("uploads: stored time of %s: %w", object, err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// OpenVersion returns earlier contents of a file, under the same decision as the file.
func (s *Service) OpenVersion(ctx context.Context, p model.Principal, object string, version int) (Contents, io.ReadCloser, error) {
	list, err := s.Contents(ctx, p, object)
	if err != nil {
		return Contents{}, nil, err
	}
	for _, c := range list {
		if c.Version != version {
			continue
		}
		allowed := s.MayRead(p, object)
		if err := s.record(ctx, "upload.read", p, object, map[bool]string{true: "allow", false: "deny"}[allowed], fmt.Sprintf("version %d", version)); err != nil {
			return Contents{}, nil, err
		}
		if !allowed {
			return Contents{}, nil, ErrDenied
		}
		if !c.Current {
			body, err := s.Store.Open(ctx, c.key)
			return c, body, err
		}
		f, err := s.Get(ctx, p, object)
		if err != nil {
			return Contents{}, nil, err
		}
		body, size, err := s.open(ctx, f)
		c.Size = size
		return c, body, err
	}
	return Contents{}, nil, ErrNotFound
}

// versionKeys lists where the earlier contents of a file are kept.
func (s *Service) versionKeys(ctx context.Context, object string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT store_key FROM upload_versions WHERE object = ?`), object)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var keys []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

// purgeVersions removes the earlier contents of a file that is removed for good.
func (s *Service) purgeVersions(ctx context.Context, object string) error {
	if !s.versions {
		return nil
	}
	keys, err := s.versionKeys(ctx, object)
	if err != nil {
		return fmt.Errorf("uploads: %w", err)
	}
	for _, k := range keys {
		if err := s.Store.Delete(ctx, k); err != nil {
			return err
		}
	}
	if _, err := s.db.ExecContext(ctx, s.q(`DELETE FROM upload_versions WHERE object = ?`), object); err != nil {
		return fmt.Errorf("uploads: %w", err)
	}
	return nil
}
