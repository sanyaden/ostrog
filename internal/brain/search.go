// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package brain

import (
	"context"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sanyaden/ostrog/internal/latin"
	"github.com/sanyaden/ostrog/internal/model"
)

// SearchQuery is what an agent looks for. An empty Text lists everything.
type SearchQuery struct {
	Text   string
	Type   string // such as "table" or "file"
	Schema string // catalog.schema
	Limit  int
}

// SearchResult is the best matches, best first.
type SearchResult struct {
	Assets []Asset `json:"assets"`
	// Total counts all matches, of which Assets may be the first.
	Total int `json:"total"`
	// Partial says that nothing matched every word, so these match only some of them.
	Partial bool `json:"partial_match,omitempty"`
}

// word is one word of a query in the forms it is looked for.
type word struct {
	text  string // as typed, in lower case
	stem  string // without its ending; "" when the word is too short to have one
	latin string // in Latin letters, as names of files are written; "" when it is in them already
}

// maxWords bounds the work of one search.
const maxWords = 16

func parts(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '\'' && r != '’' && r != 'ʼ'
	})
}

// wordsOf splits a query into words, each once.
func wordsOf(q string) []word {
	var out []word
	seen := map[string]bool{}
	for _, w := range parts(strings.ToLower(latin.Join(q))) {
		if w = strings.Trim(w, "'’ʼ"); w == "" || seen[w] || len(out) == maxWords {
			continue
		}
		seen[w] = true
		x := word{text: w, stem: stem(w)}
		if l := latin.From(w); l != w {
			x.latin = l
			if x.stem != "" {
				x.latin = latin.From(x.stem)
			}
		}
		out = append(out, x)
	}
	if len(out) == 0 && strings.TrimSpace(q) != "" {
		out = append(out, word{text: strings.TrimSpace(q)}) // only signs: looked for as they are
	}
	return out
}

// stem cuts the ending of a word, roughly: "orders" finds "order", and "договори" finds
// "договір", whose vowel changes. It knows no language, so it only ever adds results.
func stem(w string) string {
	n := utf8.RuneCountInString(w)
	if n < 5 || strings.ContainsFunc(w, unicode.IsDigit) {
		return ""
	}
	cut := 1
	switch {
	case n >= 8:
		cut = 3
	case n == 7:
		cut = 2
	}
	return string([]rune(w)[:n-cut])
}

// starts reports whether a word of text begins with prefix.
func starts(text, prefix string) bool {
	for _, p := range parts(text) {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func (w word) in(text string) bool {
	if text == "" {
		return false
	}
	text = strings.ToLower(text)
	return strings.Contains(text, w.text) || (w.stem != "" && starts(text, w.stem)) || (w.latin != "" && starts(text, w.latin))
}

// score says how well an object matches: the sum over the words of where each was found,
// and how many were. It looks only at what everyone who may browse the object sees: a
// column's description is hidden from some, so it is not a way to find the object.
func score(r model.Resource, words []word) (points, found int) {
	_, _, own := model.SplitName(r.Name)
	for _, w := range words {
		best := 0
		switch {
		case strings.EqualFold(own, w.text):
			best = 7 // the very name
		case w.in(own):
			best = 5
		case w.in(r.Name):
			best = 4
		case w.in(r.Comment):
			best = 3
		default:
			for k, v := range r.Tags {
				if w.in(k) || w.in(v) {
					best = 3
				}
			}
			for _, c := range r.Columns {
				if best == 0 && w.in(c.Name) {
					best = 2
				}
			}
		}
		if best > 0 {
			found++
			points += best
		}
	}
	return points, found
}

// Search returns the objects the caller may browse that match q in their name, comment,
// tags or column names, best first. When none has all the words, those with some of them
// are returned and marked so.
func (s *Service) Search(ctx context.Context, c Caller, q SearchQuery) (SearchResult, error) {
	start := time.Now()
	if q.Limit <= 0 || q.Limit > MaxSearchResults {
		q.Limit = 20
	}
	text := strings.ToLower(strings.TrimSpace(clip(q.Text, MaxQueryBytes)))
	words := wordsOf(text)
	// A short word alone ("of", "the") says nothing about an object that lacks the others.
	var telling []word
	for _, w := range words {
		if utf8.RuneCountInString(w.text) > 3 {
			telling = append(telling, w)
		}
	}
	type hit struct {
		res    model.Resource
		points int
	}
	var all, some []hit
	for _, res := range s.Authz.Objects.List() { // sorted by name
		cat, sch, _ := model.SplitName(res.Name)
		if (q.Type != "" && !strings.EqualFold(q.Type, res.Type)) || (q.Schema != "" && q.Schema != cat+"."+sch) {
			continue
		}
		if _, ok := s.Authz.Browse(c.Principal, res.Name); !ok {
			continue
		}
		if points, found := score(res, words); found == len(words) {
			all = append(all, hit{res, points})
		} else if points, found := score(res, telling); found > 0 && len(all) == 0 {
			some = append(some, hit{res, points})
		}
	}
	out := SearchResult{Assets: []Asset{}}
	if len(all) == 0 && len(some) > 0 {
		all, out.Partial = some, true
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].points > all[j].points })
	out.Total = len(all)
	for _, h := range all[:min(len(all), q.Limit)] {
		out.Assets = append(out.Assets, s.view(c.Principal, h.res, false))
	}
	details := map[string]any{"query": text, "results": len(out.Assets)}
	if q.Type != "" {
		details["type"] = clip(q.Type, 64)
	}
	if q.Schema != "" {
		details["schema"] = clip(q.Schema, 256)
	}
	if err := s.Record(ctx, c, "search_assets", "", "allow", start, details); err != nil {
		return SearchResult{}, err
	}
	return out, nil
}
