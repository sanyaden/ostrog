package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/storozhovyi"
)

var ctx = context.Background()

func fixed() time.Time { return time.Date(2026, 12, 21, 9, 30, 0, 0, time.UTC) }

// log writes a small audit log and returns its path.
func log(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.db")
	l, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	l.SetClock(func() time.Time { return now })
	for _, r := range []audit.Record{
		{Actor: "user:alice", Action: "gateway.SelectFromColumns", Object: "main.sales.orders", Decision: "allow"},
		{Actor: "user:dave", Action: "gateway.SelectFromColumns", Object: "main.hr.salaries", Decision: "deny"},
		{Actor: "sp:research-agent", OnBehalfOf: "user:bob", Action: "mcp.query", Object: "main.sales.orders", Decision: "allow"},
	} {
		if err := l.Write(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func call(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(ctx, args, &out, &errOut, fixed)
	return code, out.String(), errOut.String()
}

func TestReportCommandWritesMarkdownByDefault(t *testing.T) {
	code, out, errOut := call("report", "-db", log(t))
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	// The default period ends at the start of today, UTC.
	for _, want := range []string{"# Watchman report: 2026-12-14 00:00 UTC to 2026-12-21 00:00 UTC", "Records in the period: 3",
		"| user:dave |  | gateway.SelectFromColumns | main.hr.salaries | 1 |", "| sp:research-agent | user:bob | mcp |"} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q\n%s", want, out)
		}
	}
}

func TestReportCommandJSONPeriodAndFile(t *testing.T) {
	path := log(t)
	code, out, errOut := call("report", "-db", path, "-format", "json", "-to", "2026-12-19", "-days", "2", "-top", "1")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var rep storozhovyi.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Records != 3 || len(rep.Access) != 1 || !rep.From.Equal(time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("report: %+v", rep)
	}

	// An RFC 3339 end before the records: an empty period.
	code, out, _ = call("report", "-db", path, "-format", "json", "-to", "2026-12-18T11:00:00+00:00")
	if code != 0 || json.Unmarshal([]byte(out), &rep) != nil || rep.Records != 0 {
		t.Fatalf("exit %d, records %d", code, rep.Records)
	}

	file := filepath.Join(t.TempDir(), "report.md")
	code, out, errOut = call("report", "-db", path, "-out", file)
	if code != 0 || out != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	st, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("the report names people: only its owner may read it, got %v", st.Mode().Perm())
	}
	b, _ := os.ReadFile(file)
	if !strings.Contains(string(b), "# Watchman report") {
		t.Fatalf("file: %s", b)
	}
}

func TestReportCommandRefusesBadInput(t *testing.T) {
	path := log(t)
	t.Setenv("STOROZHOVYI_TEST_EMPTY", "")
	for name, args := range map[string][]string{
		"no source":     {"report"},
		"two sources":   {"report", "-db", path, "-postgres-dsn-env", "X"},
		"bad format":    {"report", "-db", path, "-format", "xml"},
		"bad day":       {"report", "-db", path, "-to", "yesterday"},
		"zero days":     {"report", "-db", path, "-days", "0"},
		"too many days": {"report", "-db", path, "-days", "367"},
		"zero top":      {"report", "-db", path, "-top", "0"},
		"extra":         {"report", "-db", path, "more"},
		"unknown flag":  {"report", "-db", path, "-delete"},
		"missing file":  {"report", "-db", filepath.Join(t.TempDir(), "none.db")},
		"empty secret":  {"report", "-postgres-dsn-env", "STOROZHOVYI_TEST_EMPTY"},
		"bad out":       {"report", "-db", path, "-out", filepath.Join(t.TempDir(), "no", "such", "dir", "r.md")},
	} {
		if code, out, errOut := call(args...); code != 1 || out != "" || !strings.HasPrefix(errOut, "storozhovyi: ") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, out, errOut)
		}
	}
	for _, args := range [][]string{nil, {"serve"}, {"help"}} {
		if code, _, errOut := call(args...); code != 2 || !strings.Contains(errOut, "storozhovyi report") {
			t.Errorf("%v: exit %d, stderr %q", args, code, errOut)
		}
	}
}

func TestReportCommandReadsThePostgresSecretFromTheEnvironment(t *testing.T) {
	const secret = "s3cret-pass"
	t.Setenv("STOROZHOVYI_TEST_DSN", "postgres://ostrog:"+secret+"@127.0.0.1:1/none?sslmode=disable&connect_timeout=2")
	code, _, errOut := call("report", "-postgres-dsn-env", "STOROZHOVYI_TEST_DSN")
	if code != 1 || strings.Contains(errOut, secret) {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}
