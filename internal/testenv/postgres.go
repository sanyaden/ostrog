package testenv

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib" // PostgreSQL driver
)

// PostgresEnv names the variable that holds a connection URL to a scratch PostgreSQL
// database, for example postgres://postgres:postgres@127.0.0.1:5432/postgres?sslmode=disable.
// Tests that need PostgreSQL are skipped without it, unless RequirePostgresEnv is set,
// as it is in CI, where skipping them silently would hide a regression.
const (
	PostgresEnv        = "OSTROG_TEST_POSTGRES_DSN"
	RequirePostgresEnv = "OSTROG_TEST_REQUIRE_POSTGRES"
)

// PostgresSchema creates an empty schema in the scratch database and returns a connection
// URL that works inside it. The schema is dropped when the test ends.
func PostgresSchema(t testing.TB) string {
	t.Helper()
	base := os.Getenv(PostgresEnv)
	if base == "" {
		if os.Getenv(RequirePostgresEnv) != "" {
			t.Fatalf("%s is not set", PostgresEnv)
		}
		t.Skipf("set %s to run this test against PostgreSQL", PostgresEnv)
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme == "" {
		t.Fatalf("%s must be a connection URL: %v", PostgresEnv, err)
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	schema := "ostrog_test_" + hex.EncodeToString(b)
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil { // #nosec G202 -- the name is generated above
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`) // #nosec G202 -- the name is generated above
		_ = admin.Close()
	})
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}
