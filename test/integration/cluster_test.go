//go:build integration

package integration

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The stack runs a second ostrog process over the same files and the same PostgreSQL.
var (
	secondAPI   = env("OSTROG_SECOND_API_URL", "http://127.0.0.1:18181")
	secondGuard = env("OSTROG_SECOND_GUARD_URL", "http://127.0.0.1:18082")
)

// A caller may reach either process: a token issued by one is good on the other, and an
// object looked up through one guard is known to the other.
func TestACallerMayReachEitherProcess(t *testing.T) {
	deadline := time.Now().Add(2 * time.Minute)
	for {
		code, _, err := do(http.MethodGet, secondAPI+"/readyz", "", nil, nil)
		if err == nil && code == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the second process is not ready: %d %v", code, err)
		}
		time.Sleep(time.Second)
	}

	bob := token(t, "user:bob") // issued by the first process
	if code, out := call(t, http.MethodGet, secondAPI+"/v1/catalog/search?q=nation", bob, nil); code != http.StatusOK {
		t.Fatalf("a token of the first process on the second: %d %v", code, out)
	}
	if code, _ := call(t, http.MethodGet, secondAPI+"/v1/catalog/search?q=nation", bob+"0", nil); code != http.StatusUnauthorized {
		t.Fatalf("a token nobody issued: %d", code)
	}
	// And the other way round.
	code, out := call(t, http.MethodPost, secondAPI+"/v1/tokens", admin, map[string]string{"principal": "user:carol"})
	if code != http.StatusCreated {
		t.Fatalf("a token from the second process: %d %v", code, out)
	}
	carol, _ := out["token"].(string)
	if code, out := call(t, http.MethodGet, apiURL+"/v1/catalog/search?q=nation", carol, nil); code != http.StatusOK {
		t.Fatalf("a token of the second process on the first: %d %v", code, out)
	}

	// The second guard has never been asked about this table; the first has.
	id := tableID(t, "main.hr.candidates")
	ask := map[string]string{"table_id": id, "operation": "READ"}
	code, out = call(t, http.MethodPost, secondGuard+uc+"/temporary-table-credentials", "", ask)
	if code != http.StatusForbidden || strings.Contains(fmt.Sprint(out["message"]), "unknown table_id") {
		t.Fatalf("the second guard does not know an id the first has seen: %d %v", code, out)
	}
	// What no process has seen is still refused as unknown.
	code, out = call(t, http.MethodPost, secondGuard+uc+"/temporary-table-credentials", "", map[string]string{"table_id": "00000000-0000-0000-0000-000000000001", "operation": "READ"})
	if code != http.StatusForbidden || !strings.Contains(fmt.Sprint(out["message"]), "unknown table_id") {
		t.Fatalf("an id nobody has seen: %d %v", code, out)
	}
}
