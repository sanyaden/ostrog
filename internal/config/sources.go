// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/sanyaden/ostrog/internal/catalog"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/uploads"
)

// FileSource connects a bucket of an S3-compatible store.
type FileSource struct {
	Name         string `yaml:"name"`
	Endpoint     string `yaml:"endpoint"`
	Bucket       string `yaml:"bucket"`
	Folder       string `yaml:"folder"`
	Region       string `yaml:"region"`
	VirtualHost  bool   `yaml:"virtual_host"`
	AccessKeyEnv string `yaml:"access_key_env"`
	SecretKeyEnv string `yaml:"secret_key_env"`
	// Catalog is the catalog the files are in; Owner owns it until ownership is passed on.
	Catalog string `yaml:"catalog"`
	Owner   string `yaml:"owner"`
	// Schemas puts folders at the top into schemas of the catalog: "HR docs": files.hr.
	Schemas  map[string]string `yaml:"schemas"`
	MaxFiles int               `yaml:"max_files"`
}

func (c *Config) checkSources(fail func(string, ...any)) {
	if len(c.FileSources) > 0 && c.uploadStore() == "" {
		fail("file_sources needs uploads to be configured")
	}
	names, taken := map[string]bool{}, map[string]bool{}
	for _, cat := range c.UnityCatalog.DiscoverCatalogs {
		taken[cat] = true
	}
	for _, cat := range c.Trino.Catalogs {
		taken[cat] = true
	}
	for _, f := range c.FileSources {
		if f.Name == "" || names[f.Name] {
			fail("file_sources: every source needs a name of its own")
		}
		names[f.Name] = true
		if taken[f.Catalog] {
			fail("file_sources: %s: the catalog %q belongs to another source of objects", f.Name, f.Catalog)
		}
		taken[f.Catalog] = true
		if _, err := model.ParseRef(f.Owner); err != nil {
			fail("file_sources: %s: owner: %v", f.Name, err)
		}
		if f.AccessKeyEnv == "" || f.SecretKeyEnv == "" {
			fail("file_sources: %s needs access_key_env and secret_key_env", f.Name)
		}
		if f.MaxFiles < 0 {
			fail("file_sources: %s: max_files must not be negative", f.Name)
		}
	}
}

func (rt *Runtime) connectSources() error {
	for _, f := range rt.Config.FileSources {
		access, err := Secret("file_sources."+f.Name+".access_key_env", f.AccessKeyEnv, 1)
		if err != nil {
			return err
		}
		secret, err := Secret("file_sources."+f.Name+".secret_key_env", f.SecretKeyEnv, 1)
		if err != nil {
			return err
		}
		src, err := uploads.NewSource(uploads.SourceConfig{Name: f.Name, Folder: f.Folder, Catalog: f.Catalog, Schemas: f.Schemas, MaxFiles: f.MaxFiles,
			S3Config: uploads.S3Config{Endpoint: f.Endpoint, Bucket: f.Bucket, Region: f.Region, VirtualHost: f.VirtualHost, AccessKey: access, SecretKey: secret}})
		if err != nil {
			return err
		}
		// An owner set at run time stays.
		if err := rt.Grants.AdoptOwner(f.Catalog, f.Owner); err != nil {
			return fmt.Errorf("file_sources: %s: %w", f.Name, err)
		}
		rt.Uploads.Sources = append(rt.Uploads.Sources, src)
	}
	return nil
}

const sourceTimeout = 3 * time.Minute

// discoverFiles registers the files of the connected buckets, and closes those that are
// gone. A bucket that cannot be read keeps what was known about it.
func (rt *Runtime) discoverFiles(ctx context.Context, res *DiscoveryResult) {
	if rt.Uploads == nil {
		return
	}
	for _, src := range rt.Uploads.Sources {
		if !rt.Serving.Load() {
			rt.keepSeen(src.Catalog(), res)
			continue
		}
		ctx, cancel := context.WithTimeout(ctx, sourceTimeout)
		files, gone, more, err := rt.Uploads.ReadSource(ctx, src)
		cancel()
		if err != nil {
			slog.Warn("a connected bucket could not be read", "source", src.Name(), "err", err)
			res.Failed = append(res.Failed, src.Name())
			rt.keepSeen(src.Catalog(), res)
			continue
		}
		if more {
			slog.Warn("a connected bucket has more files than are shown; raise max_files or narrow it with folder", "source", src.Name(), "shown", len(files))
			res.Partial = append(res.Partial, src.Name())
		}
		for _, f := range files {
			c, s, _ := model.SplitName(f.Object)
			res.schemas[c+"."+s] = SourceFiles
			cols := make([]catalog.Column, 0, len(f.Columns))
			for _, x := range f.Columns {
				cols = append(cols, catalog.Column{Name: x.Name, TypeText: x.Type})
			}
			rt.found(model.Resource{Name: f.Object, Type: uploads.TypeFile, Format: f.Format}, f.Title, cols, res)
			rt.Objects.SetColumns(f.Object, f.Columns) // a changed file may have lost some
		}
		for _, object := range gone {
			rt.Objects.Unregister(object)
		}
	}
}
