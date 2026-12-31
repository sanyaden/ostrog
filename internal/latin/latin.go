// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

// Package latin writes Cyrillic text in Latin letters. Names of objects hold Latin letters
// only, so a file is named by it, and a search finds the file by its own name.
package latin

import "strings"

// letters follow Ukrainian passports, with the letters of other Cyrillic alphabets added.
var letters = strings.NewReplacer(
	"а", "a", "б", "b", "в", "v", "г", "h", "ґ", "g", "д", "d", "е", "e", "є", "ie", "ж", "zh", "з", "z", "и", "y", "і", "i", "ї", "i", "й", "i",
	"к", "k", "л", "l", "м", "m", "н", "n", "о", "o", "п", "p", "р", "r", "с", "s", "т", "t", "у", "u", "ф", "f", "х", "kh", "ц", "ts", "ч", "ch",
	"ш", "sh", "щ", "shch", "ь", "", "ю", "iu", "я", "ia", "ё", "e", "ы", "y", "э", "e", "ъ", "", "'", "", "’", "", "ʼ", "")

// joined are the letters that macOS writes in file names as two characters.
var joined = strings.NewReplacer("и\u0306", "й", "И\u0306", "Й", "і\u0308", "ї", "І\u0308", "Ї", "е\u0308", "ё", "Е\u0308", "Ё")

// Join writes such letters as one character each.
func Join(s string) string { return joined.Replace(s) }

// From returns s in lower case with its Cyrillic letters written in Latin ones.
func From(s string) string { return letters.Replace(strings.ToLower(Join(s))) }
