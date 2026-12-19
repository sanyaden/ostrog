// Package testenv prepares the example configuration for tests.
package testenv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Examples copies the example configuration into a temporary directory and returns the
// path of ostrog.yaml there. Each edit is a pair: text to find in ostrog.yaml and its
// replacement. root is the path of the repository root, relative to the test.
func Examples(t testing.TB, root string, edits ...string) string {
	t.Helper()
	dir := t.TempDir()
	files, err := filepath.Glob(filepath.Join(root, "examples", "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no example files under %s: %v", root, err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- test helper reading the repository's own examples
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Base(f) == "ostrog.yaml" {
			s := string(b)
			for i := 0; i+1 < len(edits); i += 2 {
				if !strings.Contains(s, edits[i]) {
					t.Fatalf("example ostrog.yaml does not contain %q", edits[i])
				}
				s = strings.Replace(s, edits[i], edits[i+1], 1)
			}
			b = []byte(s)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(f)), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "ostrog.yaml")
}

// Edit rewrites one file next to the configuration.
func Edit(t testing.TB, cfgPath, name, find, replace string) {
	t.Helper()
	p := filepath.Join(filepath.Dir(cfgPath), name)
	b, err := os.ReadFile(p) // #nosec G304 -- test helper
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), find) {
		t.Fatalf("%s does not contain %q", name, find)
	}
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), find, replace, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}
