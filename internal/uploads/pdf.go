// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package uploads

import (
	"context"
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"strings"
	"time"

	"github.com/klippa-app/go-pdfium/requests"
	"github.com/klippa-app/go-pdfium/webassembly"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/experimental"
)

// A PDF comes from anyone and its format is the kind that breaks parsers, so PDFium reads
// it as WebAssembly: without the disk, the network or this process's memory, with a limit
// on its own memory and on its time. Every file gets a machine of its own.
const (
	pdfMemoryPages = 192 << 20 >> 16 // of 64 KiB each
	pdfTime        = 60 * time.Second
)

var (
	pdfTurn = make(chan struct{}, 1) // one at a time: this process also decides who may read what, and must not run out of memory
	// The compiled PDFium is kept: compiling takes about a second, once in a process.
	pdfCompiled = wazero.NewCompilationCache()
)

// pdfMachine describes the machine one PDF is read in. It stops when ctx ends.
func pdfMachine(ctx context.Context) webassembly.Config {
	return webassembly.Config{
		Context: ctx, MaxIdle: 1, MaxTotal: 1,
		FSConfig: wazero.NewFSConfig(), // nothing is mounted; left out, the library mounts the whole disk
		Stdout:   io.Discard, Stderr: io.Discard,
		RuntimeConfig: wazero.NewRuntimeConfig().WithCoreFeatures(api.CoreFeaturesV2 | experimental.CoreFeaturesExceptionHandling).
			WithMemoryLimitPages(pdfMemoryPages).WithCloseOnContextDone(true).WithCompilationCache(pdfCompiled),
	}
}

// pdfText returns the text of a PDF, each page under a line with its number, and whether
// it stopped before the end.
func pdfText(ctx context.Context, raw []byte, limit int) (text string, more bool, err error) {
	select {
	case pdfTurn <- struct{}{}:
		defer func() {
			debug.FreeOSMemory() // the machine, and at first its compiler, leave hundreds of megabytes behind
			<-pdfTurn
		}()
	case <-ctx.Done():
		return "", false, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(ctx, pdfTime)
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			text, more, err = "", false, fmt.Errorf("the PDF could not be read: %v", r)
		}
		if ctx.Err() != nil {
			text, more, err = "", false, errors.New("reading the PDF took too long")
		}
	}()
	pool, err := webassembly.Init(pdfMachine(ctx))
	if err != nil {
		return "", false, err
	}
	defer func() { _ = pool.Close() }()
	pdf, err := pool.GetInstanceWithContext(ctx)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = pdf.Close() }()
	doc, err := pdf.OpenDocument(&requests.OpenDocument{File: &raw})
	if err != nil {
		return "", false, err
	}
	count, err := pdf.FPDF_GetPageCount(&requests.FPDF_GetPageCount{Document: doc.Document})
	if err != nil {
		return "", false, err
	}
	var out strings.Builder
	found := false
	for i := 0; i < count.PageCount; i++ {
		if out.Len() >= limit {
			return out.String(), true, nil
		}
		page, err := pdf.GetPageText(&requests.GetPageText{Page: requests.Page{ByIndex: &requests.PageByIndex{Document: doc.Document, Index: i}}})
		if ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		if err != nil {
			more = true // one bad page does not hide the others
			continue
		}
		t := strings.TrimSpace(strings.ReplaceAll(page.Text, "\r\n", "\n"))
		found = found || t != ""
		fmt.Fprintf(&out, "[page %d of %d]\n%s\n\n", i+1, count.PageCount, t)
	}
	if !found {
		return "", more, nil
	}
	return out.String(), more, nil
}
