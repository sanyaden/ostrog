// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package uploads

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/parquet-go/parquet-go"
	"github.com/tetratelabs/wazero"

	"github.com/sanyaden/ostrog/internal/testenv"
)

func TestTextOfAPDF(t *testing.T) {
	text, more, err := pdfText(ctx, testenv.PDF("Їжак і ґанок, 42", "Друга сторінка"), 1<<20)
	if err != nil || more || text != "[page 1 of 2]\nЇжак і ґанок, 42\n\n[page 2 of 2]\nДруга сторінка\n\n" {
		t.Fatalf("%q %v %v", text, more, err)
	}
	if text, more, err = pdfText(ctx, testenv.PDF("one", "two"), 5); err != nil || !more || strings.Contains(text, "two") {
		t.Fatalf("a limit: %q %v %v", text, more, err)
	}
	if text, _, err = pdfText(ctx, testenv.PDF("", ""), 100); err != nil || text != "" {
		t.Fatalf("a scan: %q %v", text, err)
	}
	whole := testenv.PDF("one")
	for name, raw := range map[string][]byte{"cut": whole[:len(whole)/3], "empty": {}, "not one": []byte("%PDF-1.7 hello")} {
		if text, _, err := pdfText(ctx, raw, 100); err == nil {
			t.Errorf("%s: %q", name, text)
		}
	}
}

// A PDF is read by a machine that sees no disk and stops when it is told to.
func TestThePDFMachineIsClosed(t *testing.T) {
	if !reflect.DeepEqual(pdfMachine(ctx).FSConfig, wazero.NewFSConfig()) {
		t.Fatal("something of the disk is mounted")
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if text, _, err := pdfText(stopped, testenv.PDF("one"), 100); err == nil {
		t.Fatalf("%q", text)
	}
}

func TestTextOfOfficeFiles(t *testing.T) {
	doc := func(name, body string) []byte { return workbook(t, map[string]string{name: body}) }
	for name, c := range map[string]struct {
		ext, want string
		raw       []byte
	}{
		"word": {"docx", "Договір № 5\nНазва\tСума\t\nКабель\t42\t\n\nкінець\n", doc("word/document.xml",
			`<w:document xmlns:w="w"><w:body><w:p><w:pPr><w:tabs><w:tab w:pos="1"/></w:tabs></w:pPr><w:r><w:t>Договір </w:t></w:r><w:r><w:t>№ 5</w:t></w:r><w:r><w:delText>старе</w:delText></w:r></w:p>`+
				`<w:tbl><w:tr><w:tc><w:p><w:r><w:t>Назва</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Сума</w:t></w:r></w:p></w:tc></w:tr><w:tr><w:tc><w:p><w:r><w:t>Кабель</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>42</w:t></w:r></w:p></w:tc></w:tr></w:tbl>`+
				`<w:p/><w:p><w:r><mc:AlternateContent xmlns:mc="mc"><mc:Choice><w:t>кінець</w:t></mc:Choice><mc:Fallback><w:t>кінець</w:t></mc:Fallback></mc:AlternateContent></w:r></w:p></w:body></w:document>`)},
		"opendocument": {"odt", "Заголовок\nслово жирне  далі\n", doc("content.xml",
			`<o:c xmlns:o="o" xmlns:text="t"><o:style>ні</o:style><text:tracked-changes><text:p>стерте</text:p></text:tracked-changes><text:h>Заголовок</text:h><text:p>слово <text:span>жирне</text:span> <text:s/>далі</text:p></o:c>`)},
		"slides in order": {"pptx", "[slide 2]\nдруга\n\n[slide 10]\nдесята\n\n", workbook(t, map[string]string{
			"ppt/slides/slide10.xml": `<d><a:p xmlns:a="a"><a:t>десята</a:t></a:p></d>`, "ppt/slides/slide2.xml": `<d><a:p xmlns:a="a"><a:t>друга</a:t></a:p></d>`, "ppt/slides/_rels/slide2.xml.rels": `<x/>`})},
	} {
		text, more, err := officeText(c.ext, c.raw, 1<<20)
		if err != nil || more || text != c.want {
			t.Errorf("%s: %q %v %v", name, text, more, err)
		}
	}
	long := `<d><p><t>` + strings.Repeat("a", 100) + `</t></p><p><t>b</t></p></d>`
	for ext, name := range map[string]string{"docx": "word/document.xml", "pptx": "ppt/slides/slide1.xml"} {
		if text, more, err := officeText(ext, doc(name, long), 50); err != nil || !more || strings.Contains(text, "b") {
			t.Errorf("%s over the limit: %v %v", ext, more, err)
		}
		if text, more, err := officeText(ext, doc(name, `<d><p><t>ціле</t></p><p`), 50); err != nil || !more || !strings.Contains(text, "ціле") {
			t.Errorf("%s damaged: %q %v %v", ext, text, more, err)
		}
		if _, _, err := officeText(ext, doc(name, `<d`), 50); err == nil {
			t.Errorf("%s: garbage accepted", ext)
		}
		if _, _, err := officeText(ext, doc("other", ""), 50); err == nil {
			t.Errorf("%s: another archive accepted", ext)
		}
	}
	if _, _, err := officeText("docx", []byte("PK"), 50); err == nil {
		t.Error("not an archive")
	}
}

// Every group of rows is read, not only the first.
func TestParquetIsReadToTheEnd(t *testing.T) {
	type row struct {
		N int64 `parquet:"n"`
	}
	var b bytes.Buffer
	w := parquet.NewGenericWriter[row](&b)
	for i := range 3 {
		if _, err := w.Write([]row{{int64(i)}}); err != nil {
			t.Fatal(err)
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := tableText("parquet", b.Bytes()); err != nil || got.Text != "n\n0\n1\n2\n" || got.Truncated {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestTextFollowsTheRightToRead(t *testing.T) {
	e := sqlite(t)
	add := func(name, body string) string {
		t.Helper()
		f, err := e.Upload(ctx, ann, Request{Schema: "lake.docs", FileName: name}, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		return f.Object
	}
	note := add("note.txt", "\xef\xbb\xbfпривіт")
	if got, err := e.Text(ctx, ann, note); err != nil || got.Text != "привіт" || got.Truncated {
		t.Fatalf("%+v %v", got, err)
	}
	// rob's rows would be filtered, and a file cannot be: he gets none of it.
	if got, err := e.Text(ctx, rob, note); !errors.Is(err, ErrDenied) || got.Text != "" {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := e.Text(ctx, stranger, note); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	scan := add("scan.pdf", string(testenv.PDF("")))
	if got, err := e.Text(ctx, ann, scan); err != nil || got.Text != "" || !strings.Contains(got.Note, "scan") {
		t.Fatalf("%+v %v", got, err)
	}
	for _, object := range []string{add("a.png", "x"), add("old.csv", "\xcf\xf0\xe8\xe2"), add("bad.pdf", "x"), add("bad1.xlsx", "x"), add("bad2.docx", "x")} {
		if _, err := e.Text(ctx, ann, object); !errors.Is(err, ErrNoText) {
			t.Errorf("%s: %v", object, err)
		}
	}
	big := add("big.log", strings.Repeat("ї", maxTextBytes/2+1))
	if got, err := e.Text(ctx, ann, big); err != nil || !got.Truncated || len(got.Text) != maxTextBytes {
		t.Fatalf("%d %v %v", len(got.Text), got.Truncated, err)
	}
	if n := len(e.records); n != 8 {
		t.Fatalf("Text records nothing by itself; only the uploads are on record: %d", n)
	}
}
