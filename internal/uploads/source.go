// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package uploads

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/sanyaden/ostrog/internal/model"
)

// ErrReadOnly refuses a change to a file that lives in somebody else's bucket.
var ErrReadOnly = errors.New("this file is in a connected bucket, which ostrog only reads")

// SourceConfig connects a bucket whose files are shown where they lie. Ostrog lists and
// reads it, and never writes to it.
type SourceConfig struct {
	S3Config
	// Name is what people call the source.
	Name string
	// Folder limits the source to the keys below it, such as "shared/docs/".
	Folder string
	// Catalog is the catalog its files are in. A folder at the top is a schema of it.
	Catalog string
	// Schemas puts a folder at the top into a schema of its own choice instead.
	Schemas map[string]string
	// MaxFiles bounds how many files are shown; DefaultMaxFiles when zero.
	MaxFiles int
}

// Limits of a source.
const (
	DefaultMaxFiles = 10000
	looksPerRun     = 200 // how many new tables are opened for their columns in one run
	maxListing      = 16 << 20
)

// Source is a connected bucket.
type Source struct {
	cfg SourceConfig
	s3  *S3
}

// NewSource checks cfg and returns a source. It does not talk to the bucket.
func NewSource(cfg SourceConfig) (*Source, error) {
	if !model.ValidName(cfg.Catalog, 1, 1) {
		return nil, fmt.Errorf("file source %q: catalog %q is not a name", cfg.Name, cfg.Catalog)
	}
	for f, s := range cfg.Schemas {
		if !model.ValidName(s, 2, 2) || !strings.HasPrefix(s, cfg.Catalog+".") || strings.Contains(strings.Trim(f, "/"), "/") {
			return nil, fmt.Errorf("file source %q: schemas puts a folder at the top into a schema of the catalog %s, not %q into %q", cfg.Name, cfg.Catalog, f, s)
		}
	}
	if cfg.Folder != "" && !strings.HasSuffix(cfg.Folder, "/") {
		cfg.Folder += "/"
	}
	cfg.Prefix = "" // that one is for ostrog's own keys
	if cfg.HTTP == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.ResponseHeaderTimeout = 30 * time.Second
		// A signed request goes to the configured store and nowhere else.
		cfg.HTTP = &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	s, err := NewS3(cfg.S3Config)
	if err != nil {
		return nil, fmt.Errorf("file source %q: %w", cfg.Name, err)
	}
	cfg.S3Config = s.cfg
	if cfg.MaxFiles <= 0 {
		cfg.MaxFiles = DefaultMaxFiles
	}
	return &Source{cfg: cfg, s3: s}, nil
}

// Name returns the source's name.
func (s *Source) Name() string { return s.cfg.Name }

// Catalog returns the catalog the source's files are in.
func (s *Source) Catalog() string { return s.cfg.Catalog }

// awsEscape writes a path or a value the way request signing wants it.
func awsEscape(v string, slash bool) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strings.IndexByte("-_.~", c) >= 0 || (slash && c == '/') {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

func (s *Source) get(ctx context.Context, key string, query url.Values) (*http.Response, error) {
	u := *s.s3.base
	raw := "/"
	if s.cfg.VirtualHost {
		u.Host = s.cfg.Bucket + "." + u.Host
	} else {
		raw += s.cfg.Bucket
		if key != "" {
			raw += "/"
		}
	}
	u.Path, u.RawPath = raw+key, raw+awsEscape(key, true)
	u.RawQuery = strings.ReplaceAll(query.Encode(), "+", "%20")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	s.s3.sign(req, emptyHash, s.s3.now())
	resp, err := s.cfg.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("file source %q: %w", s.cfg.Name, err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound && key != "" {
			return nil, ErrNotFound // removed from the bucket since it was listed
		}
		return nil, fmt.Errorf("file source %q: the store answered %s", s.cfg.Name, resp.Status)
	}
	return resp, nil
}

// remote is one file of a bucket, as the last listing had it.
type remote struct {
	Key      string    `xml:"Key"`
	Size     int64     `xml:"Size"`
	ETag     string    `xml:"ETag"`
	Modified time.Time `xml:"LastModified"`

	source  *Source
	columns []model.Column
	looked  bool
}

// list reads the bucket's listing, at most MaxFiles files. more says that there are others.
func (s *Source) list(ctx context.Context) (out []remote, more bool, err error) {
	q := url.Values{"list-type": {"2"}, "max-keys": {"1000"}}
	if s.cfg.Folder != "" {
		q.Set("prefix", s.cfg.Folder)
	}
	for {
		resp, err := s.get(ctx, "", q)
		if err != nil {
			return nil, false, err
		}
		var page struct {
			Contents []remote `xml:"Contents"`
			More     bool     `xml:"IsTruncated"`
			Next     string   `xml:"NextContinuationToken"`
		}
		err = xml.NewDecoder(io.LimitReader(resp.Body, maxListing)).Decode(&page)
		_ = resp.Body.Close()
		if err != nil {
			return nil, false, fmt.Errorf("file source %q: the listing could not be read: %w", s.cfg.Name, err)
		}
		for _, f := range page.Contents {
			if !strings.HasPrefix(f.Key, s.cfg.Folder) || strings.HasSuffix(f.Key, "/") || hidden(f.Key) {
				continue
			}
			if len(out) == s.cfg.MaxFiles {
				return out, true, nil
			}
			f.source = s
			out = append(out, f)
		}
		if !page.More || page.Next == "" {
			return out, false, nil
		}
		q.Set("continuation-token", page.Next)
	}
}

// hidden reports whether a key is nothing a person put there to be found: a part that
// begins with a dot, or the leftovers of table formats and copies.
func hidden(key string) bool {
	for _, p := range strings.Split(key, "/") {
		if strings.HasPrefix(p, ".") || p == "_SUCCESS" || p == "_delta_log" || p == "Thumbs.db" {
			return true
		}
	}
	return false
}

// place says where a key is shown: its schema, its object name, and the folder below the
// schema. The name ends in a mark made from the whole key, so it is the same in every
// run and process, and two files never share it.
func (s *Source) place(key string) (object, folder string) {
	rel := strings.TrimPrefix(key, s.cfg.Folder)
	top, rest, nested := strings.Cut(rel, "/")
	schema := s.cfg.Catalog + ".root"
	if nested {
		schema = ""
		for f, to := range s.cfg.Schemas {
			if strings.Trim(f, "/") == top {
				schema = to
			}
		}
		if schema == "" {
			name := strings.ToLower(nameFrom(top + ".x"))
			if name == "" || strings.HasPrefix(name, "file_") {
				name = "folder_" + mark(top)
			}
			schema = s.cfg.Catalog + "." + name
		}
	} else {
		rest = rel
	}
	if folder = path.Dir(rest); folder == "." || folder == "/" {
		folder = ""
	}
	name := nameFrom(path.Base(rest))
	if len(name) > 80 {
		name = name[:80]
	}
	if name == "" || strings.HasPrefix(name, "file_") {
		name = "file"
	}
	return schema + "." + name + "_" + mark(key), strings.Trim(folder, "/")
}

func mark(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:4])
}

func (f remote) file(object string) File {
	_, folder := f.source.place(f.Key)
	return File{Object: object, FileName: path.Base(f.Key), Size: f.Size, Created: f.Modified, Folder: folder, Version: 1, Source: f.source.cfg.Name, key: f.Key, columns: f.columns, remote: f.source}
}

// SourceFile is a file a run found, for the registry.
type SourceFile struct {
	Object, Title, Format string
	Columns               []model.Column
}

// ReadSource lists a source again. It returns every file it has now, the objects that
// are gone since the last run, and whether the bucket holds more than is shown. When the
// bucket cannot be read, what was known about it stays.
func (s *Service) ReadSource(ctx context.Context, src *Source) (files []SourceFile, gone []string, more bool, err error) {
	list, more, err := src.list(ctx)
	if err != nil {
		return nil, nil, false, err
	}
	s.mu.Lock()
	was := s.remotes[src.cfg.Name]
	s.mu.Unlock()
	now, looks := make(map[string]remote, len(list)), 0
	for _, f := range list {
		object, _ := src.place(f.Key)
		if old, ok := was[object]; ok && old.ETag == f.ETag && old.Size == f.Size && old.looked {
			f.columns, f.looked = old.columns, true
		} else if hasColumns(f.Key) && f.Size <= maxLook && looks < looksPerRun && ctx.Err() == nil {
			looks++
			f.columns, f.looked = s.columnsIn(ctx, f.file(object)), true
		}
		now[object] = f
		files = append(files, SourceFile{Object: object, Title: strings.TrimPrefix(f.Key, src.cfg.Folder), Format: KindOf(f.Key), Columns: f.columns})
	}
	for object := range was {
		if _, ok := now[object]; !ok {
			gone = append(gone, object)
		}
	}
	s.mu.Lock()
	if s.remotes == nil {
		s.remotes = map[string]map[string]remote{}
	}
	s.remotes[src.cfg.Name] = now
	s.mu.Unlock()
	return files, gone, more, nil
}

// remoteFile returns a file of a connected bucket.
func (s *Service) remoteFile(object string) (File, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, files := range s.remotes {
		if f, ok := files[object]; ok {
			return f.file(object), true
		}
	}
	return File{}, false
}

func (s *Service) remoteFiles() []File {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []File
	for _, files := range s.remotes {
		for object, f := range files {
			out = append(out, f.file(object))
		}
	}
	return out
}

// open returns the bytes of a file, from ostrog's own store or from its bucket, and how
// many there are: a file in a bucket may have changed since it was listed.
func (s *Service) open(ctx context.Context, f File) (io.ReadCloser, int64, error) {
	if f.remote == nil {
		body, err := s.Store.Open(ctx, f.key)
		return body, f.Size, err
	}
	resp, err := f.remote.get(ctx, f.key, nil)
	if err != nil {
		return nil, 0, err
	}
	return resp.Body, resp.ContentLength, nil
}
