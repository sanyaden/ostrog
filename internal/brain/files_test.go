// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package brain

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/testenv"
	"github.com/sanyaden/ostrog/internal/uploads"
)

var root = model.Principal{ID: "root", Kind: model.KindUser}

// withFiles gives the service a store of files; add puts one there.
func withFiles(t *testing.T) (svc *Service, log *audit.Log, dir string, add func(schema, name, body string) string) {
	t.Helper()
	svc, log = service(t)
	dir = filepath.Join(t.TempDir(), "files")
	store, err := uploads.NewDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if svc.Files, err = uploads.New(ctx, log.DB(), false, svc.Authz, store, func(context.Context, string, string, string, string, string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	return svc, log, dir, func(schema, name, body string) string {
		t.Helper()
		f, err := svc.Files.Upload(ctx, root, uploads.Request{Schema: schema, FileName: name, Class: "public"}, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		return f.Object
	}
}

func TestAnAgentReadsAFileInParts(t *testing.T) {
	svc, log, _, add := withFiles(t)
	name := add("main.web", "Звіт.txt", "Їжак і ґанок")
	first, err := svc.ReadFile(ctx, callerFor(webUser), name, 0, 5)
	if err != nil || first.Text != "Їжак " || first.Next != 5 || first.Total != 12 || first.FileName != "Звіт.txt" {
		t.Fatalf("%+v %v", first, err)
	}
	rest, err := svc.ReadFile(ctx, callerFor(webUser), name, first.Next, 0)
	if err != nil || first.Text+rest.Text != "Їжак і ґанок" || rest.Next != 0 {
		t.Fatalf("%+v %v", rest, err)
	}
	if past, err := svc.ReadFile(ctx, callerFor(webUser), name, 99, 5); err != nil || past.Text != "" || past.Next != 0 {
		t.Fatalf("%+v %v", past, err)
	}
	pdf, err := svc.ReadFile(ctx, callerFor(webUser), add("main.web", "План.pdf", string(testenv.PDF("Договір № 5"))), -1, 1<<30)
	if err != nil || !strings.Contains(pdf.Text, "Договір № 5") {
		t.Fatalf("%+v %v", pdf, err)
	}
	recs := records(t, log, audit.Filter{Action: "mcp.read_file"})
	if len(recs) != 4 || recs[0].Actor != "sp:agent-1" || recs[0].OnBehalfOf != "user:w1" || recs[0].Object != name || recs[0].Decision != "allow" || !strings.Contains(string(recs[0].Details), `"chars":5`) {
		t.Fatalf("%+v", recs)
	}
	for _, r := range recs {
		if strings.Contains(string(r.Details), "жак") || strings.Contains(string(r.Details), "Договір") {
			t.Fatalf("the text itself must not be on record: %s", r.Details)
		}
	}
	a, err := svc.Get(ctx, callerFor(webUser), name)
	if err != nil || !a.Readable || a.File == nil || a.File.FileName != "Звіт.txt" || a.File.Size != 22 || a.File.Created == "" {
		t.Fatalf("%+v %v", a, err)
	}
}

func TestAnAgentReadsNoFileThePairMayNot(t *testing.T) {
	svc, log, _, add := withFiles(t)
	hr := add("main.hr", "cv.txt", "SECRET") // the agent holds BROWSE only there
	finance := add("main.finance", "plan.txt", "SECRET")
	// An address in the file is masked for the pair, and a file cannot be masked: none of it is given.
	people := add("main.web", "people.csv", "email\nSECRET\n")
	svc.Authz.Objects.SetColumns(people, nil) // a column that stays keeps its tags
	svc.Authz.Objects.SetColumns(people, []model.Column{{Name: "email", Type: "string", Tags: map[string]string{"pii": "email"}}})
	for _, c := range []struct {
		name string
		user model.Principal
		want error
	}{{hr, hrUser, uploads.ErrDenied}, {finance, webUser, ErrNotFound}, {people, webUser, uploads.ErrDenied}, {"main.web.none", webUser, ErrNotFound}, {"no name", webUser, ErrNotFound}} {
		got, err := svc.ReadFile(ctx, callerFor(c.user), c.name, 0, 0)
		if !errors.Is(err, c.want) || got.Text != "" {
			t.Errorf("%s: %+v %v", c.name, got, err)
		}
		if a, err := svc.Get(ctx, callerFor(c.user), c.name); err == nil && a.Readable {
			t.Errorf("%s is said to be readable", c.name)
		}
	}
	if _, err := svc.ReadFile(ctx, callerFor(webUser), "main.web.pages", 0, 0); err == nil || !strings.Contains(err.Error(), "query") {
		t.Errorf("a table: %v", err)
	}
	recs := records(t, log, audit.Filter{Action: "mcp.read_file", Decision: "deny"})
	if len(recs) != 6 {
		t.Fatalf("every refusal is on record: %+v", recs)
	}
	// A person's right alone is not enough: the agent's grant is taken away.
	if err := svc.Authz.Grants.Revoke(root, "main.web", "group:agents", grants.Select); err != nil {
		t.Fatal(err)
	}
	if got, err := svc.ReadFile(ctx, callerFor(webUser), add("main.web", "a.txt", "SECRET"), 0, 0); err == nil || got.Text != "" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestNoFileWithoutARecordOrAStore(t *testing.T) {
	svc, log, dir, add := withFiles(t)
	name := add("main.web", "a.txt", "SECRET")
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ReadFile(ctx, callerFor(webUser), name, 0, 0); err == nil || strings.Contains(err.Error(), dir) {
		t.Fatalf("the store is down, and where it is stays unsaid: %v", err)
	}
	if recs := records(t, log, audit.Filter{Action: "mcp.read_file"}); len(recs) != 1 || recs[0].Decision != "error" {
		t.Fatalf("%+v", recs)
	}
	name = func() string { _ = os.MkdirAll(dir, 0o700); return add("main.web", "b.txt", "SECRET") }()
	broken, err := audit.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	_ = broken.Close()
	svc.Audit = broken
	if got, err := svc.ReadFile(ctx, callerFor(webUser), name, 0, 0); !errors.Is(err, ErrAudit) || got.Text != "" {
		t.Fatalf("%+v %v", got, err)
	}
}
