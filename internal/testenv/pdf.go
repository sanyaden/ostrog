// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package testenv

import (
	"bytes"
	"fmt"
	"strings"
)

// PDF writes a document with a page for every text; an empty text makes a page without
// any, like a scan. Its font names each letter by number and says which letter that is, as
// programs that print Cyrillic text do.
func PDF(pages ...string) []byte {
	var kids, uni strings.Builder
	codes := map[rune]int{}
	objects := []string{"", "", "", "<</Type/Font/Subtype/CIDFontType2/BaseFont/F/CIDSystemInfo<</Registry(Adobe)/Ordering(Identity)/Supplement 0>>/DW 600>>", ""}
	for _, p := range pages {
		var hex strings.Builder
		for _, r := range p {
			if codes[r] == 0 {
				codes[r] = len(codes) + 1
				fmt.Fprintf(&uni, "<%04X> <%04X>\n", codes[r], r)
			}
			fmt.Fprintf(&hex, "%04X", codes[r])
		}
		content := ""
		if p != "" {
			content = fmt.Sprintf("BT /F 12 Tf 50 700 Td <%s> Tj ET", hex.String())
		}
		n := len(objects) + 1
		objects = append(objects,
			fmt.Sprintf("<</Type/Page/Parent 2 0 R/MediaBox[0 0 600 800]/Resources<</Font<</F 3 0 R>>>>/Contents %d 0 R>>", n+1),
			fmt.Sprintf("<</Length %d>>stream\n%s\nendstream", len(content), content))
		fmt.Fprintf(&kids, "%d 0 R ", n)
	}
	cmap := fmt.Sprintf("/CIDInit /ProcSet findresource begin begincmap /CMapType 2 def\n1 begincodespacerange <0000> <FFFF> endcodespacerange\n%d beginbfchar\n%sendbfchar endcmap end", len(codes), uni.String())
	objects[0] = "<</Type/Catalog/Pages 2 0 R>>"
	objects[1] = fmt.Sprintf("<</Type/Pages/Count %d/Kids[%s]>>", len(pages), kids.String())
	objects[2] = "<</Type/Font/Subtype/Type0/BaseFont/F/Encoding/Identity-H/DescendantFonts[4 0 R]/ToUnicode 5 0 R>>"
	objects[4] = fmt.Sprintf("<</Length %d>>stream\n%s\nendstream", len(cmap), cmap)
	var b, xref bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	for i, o := range objects {
		fmt.Fprintf(&xref, "%010d 00000 n \n", b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	at := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n%strailer<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xref.String(), len(objects)+1, at)
	return b.Bytes()
}
