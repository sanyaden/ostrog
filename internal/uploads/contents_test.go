// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package uploads

import (
	"archive/zip"
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/parquet-go/parquet-go"

	"github.com/sanyaden/ostrog/internal/audit"
)

func workbook(t *testing.T, parts map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for name, text := range parts {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(text))
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

const wb = `<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="A" r:id="rId3"/></sheets></workbook>`

func TestLookIntoTables(t *testing.T) {
	type row struct {
		City  string    `parquet:"city"`
		Total float64   `parquet:"total"`
		Tags  []string  `parquet:"tags,list"`
		At    time.Time `parquet:"at"`
	}
	var pq bytes.Buffer
	if err := parquet.Write(&pq, []row{{"Київ", 1.5, []string{"a", "b"}, time.Unix(0, 0)}, {"Львів", 2, nil, time.Unix(1, 0)}}); err != nil {
		t.Fatal(err)
	}
	xl := workbook(t, map[string]string{
		"xl/workbook.xml": wb, "xl/_rels/workbook.xml.rels": `<Relationships><Relationship Id="rId3" Target="worksheets/data.xml"/></Relationships>`,
		"xl/sharedStrings.xml":   `<sst><si><t>Місто</t></si><si><r><t>Ки</t></r><r><t>їв</t></r></si></sst>`,
		"xl/worksheets/data.xml": `<worksheet><sheetData><row><c r="A1" t="s"><v>0</v></c><c r="C1" t="inlineStr"><is><t>Сума</t></is></c></row><row><c r="A2" t="s"><v>1</v></c><c r="C2"><v>12.5</v></c></row><row><c r="A3" t="s"><v>99</v></c></row></sheetData></worksheet>`,
	})
	for name, c := range map[string]struct {
		ext, columns, first string
		body                []byte
	}{
		"csv":     {"csv", "a:bigint b:double c:date d:string", "1 2,5 2026-01-01 x", []byte("a;b;c;d\n1;2,5;2026-01-01;x\n2;3;;y\n")},
		"xlsx":    {"xlsx", "Місто:string :string Сума:double", "Київ  12.5", xl},
		"parquet": {"parquet", "city:string total:double tags:struct at:", "Київ 1.5", pq.Bytes()},
	} {
		s, err := look(c.ext, bytes.NewReader(c.body), 1)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var cols []string
		for _, x := range s.columns {
			cols = append(cols, x.Name+":"+x.Type)
		}
		if got := strings.Join(cols, " "); !strings.HasPrefix(got, c.columns) || len(s.rows) != 1 || !strings.HasPrefix(strings.Join(s.rows[0], " "), c.first) || !s.more {
			t.Errorf("%s: %q %q %v", name, got, s.rows, s.more)
		}
	}
	// Nothing in a file is trusted.
	for name, c := range map[string]struct {
		ext  string
		body []byte
	}{
		"not a zip": {"xlsx", []byte("hello")}, "no sheets": {"xlsx", workbook(t, map[string]string{"xl/workbook.xml": "<workbook/>"})}, "a sheet that is not there": {"xlsx", workbook(t, map[string]string{"xl/workbook.xml": wb})},
		"outside":     {"xlsx", workbook(t, map[string]string{"xl/workbook.xml": wb, "xl/_rels/workbook.xml.rels": `<Relationships><Relationship Id="rId3" Target="../../../etc/passwd"/></Relationships>`})},
		"not parquet": {"parquet", []byte("PAR1xxxxPAR1")}, "cut parquet": {"parquet", pq.Bytes()[:pq.Len()/2]}, "broken parquet": {"parquet", append([]byte("PAR1\xff\xff\xff\xff"), pq.Bytes()[8:]...)},
		"binary csv": {"csv", []byte("a\x00b")}, "empty csv": {"csv", nil}, "not a table": {"txt", []byte("x")},
	} {
		if s, err := look(c.ext, bytes.NewReader(c.body), 5); err == nil && name != "broken parquet" {
			t.Errorf("%s: %+v", name, s)
		}
	}
	if cellColumn("AB7", 0) != 27 || cellColumn("", 4) != 4 || cellColumn("ZZZZZZZZ1", 0) < maxColumns {
		t.Error("cell references")
	}
	if KindOf("a.PDF") != KindDocument || KindOf("b.zip") != KindArchive || KindOf("noext") != KindOther {
		t.Error("kinds")
	}
}

func TestFolderNames(t *testing.T) {
	for f, want := range map[string]bool{"": true, "звіти/2026": true, "a b": true, "../x": false, "/a": false, "a/": false, " a": false, "a\\b": false, "a/b/c/d/e/f": false, strings.Repeat("x", 61): false, "a\nb": false} {
		if validFolder(f) != want {
			t.Errorf("%q", f)
		}
	}
}

// A database from before folders and versions is brought up to date, with its files.
func TestAnOlderTableIsUpgraded(t *testing.T) {
	log, err := audit.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	old := `CREATE TABLE uploads (id INTEGER PRIMARY KEY AUTOINCREMENT, object TEXT NOT NULL UNIQUE, file_name TEXT NOT NULL, size BIGINT NOT NULL, sha256 TEXT NOT NULL,
		data_class TEXT NOT NULL, owner TEXT NOT NULL, store_key TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', created TEXT NOT NULL, deleted TEXT NOT NULL DEFAULT '',
		deleted_by TEXT NOT NULL DEFAULT '', delete_op TEXT NOT NULL DEFAULT '', purge_after TEXT NOT NULL DEFAULT '')`
	if _, err := log.DB().Exec(old); err != nil {
		t.Fatal(err)
	}
	if _, err := log.DB().Exec(`INSERT INTO uploads (object, file_name, size, sha256, data_class, owner, store_key, created) VALUES ('lake.docs.a', 'a.csv', 3, 'x', 'internal', 'user:ann', '', ?)`, time.Now().UTC().Format(tsLayout)); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second start finds nothing to do
		s, err := New(context.Background(), log.DB(), false, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		files, err := s.live(context.Background())
		if err != nil || len(files) != 1 || files[0].Version != 1 || files[0].Folder != "" || files[0].Changed != nil || !s.versions {
			t.Fatalf("%+v %v", files, err)
		}
	}
}
