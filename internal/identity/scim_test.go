package identity

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func scimServer(t *testing.T, users, groups []map[string]any) *httptest.Server {
	t.Helper()
	page := func(w http.ResponseWriter, r *http.Request, all []map[string]any) {
		if r.Header.Get("Authorization") != "Bearer scim-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		start, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
		count, _ := strconv.Atoi(r.URL.Query().Get("count"))
		if start < 1 {
			start = 1
		}
		end := start - 1 + count
		if end > len(all) {
			end = len(all)
		}
		var res []map[string]any
		if start-1 < len(all) {
			res = all[start-1 : end]
		}
		w.Header().Set("Content-Type", "application/scim+json")
		_ = json.NewEncoder(w).Encode(map[string]any{"totalResults": len(all), "startIndex": start, "itemsPerPage": len(res), "Resources": res})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /scim/v2/Users", func(w http.ResponseWriter, r *http.Request) { page(w, r, users) })
	mux.HandleFunc("GET /scim/v2/Groups", func(w http.ResponseWriter, r *http.Request) { page(w, r, groups) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestSCIMProviderReadsUsersGroupsAndPages(t *testing.T) {
	var users []map[string]any
	for i := 0; i < 5; i++ {
		users = append(users, map[string]any{"id": fmt.Sprintf("r%d", i), "userName": fmt.Sprintf("user%d", i), "active": i != 4,
			"emails": []map[string]any{{"value": "other@example.test"}, {"value": fmt.Sprintf("user%d@example.test", i), "primary": true}},
			"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": map[string]any{"department": "sales"}})
	}
	users = append(users, map[string]any{"id": "r9", "userName": "noflag"}) // "active" missing means active
	groups := []map[string]any{
		{"id": "g1", "displayName": "analysts", "members": []map[string]any{{"value": "r0"}, {"value": "r1"}, {"value": "unknown"}}},
		{"id": "g2", "displayName": "empty"},
		{"id": "g3"},
	}
	srv := scimServer(t, users, groups)
	p := SCIMProvider{BaseURL: srv.URL + "/scim/v2/", Token: "scim-secret", PageSize: 2}
	snap, err := p.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Users) != 6 {
		t.Fatalf("got %d users", len(snap.Users))
	}
	u0 := snap.Users[0]
	if u0.ID != "user0" || !u0.Active || u0.Email != "user0@example.test" || u0.Attributes["department"] != "sales" || len(u0.Groups) != 1 || u0.Groups[0] != "analysts" {
		t.Fatalf("user0 = %+v", u0)
	}
	if snap.Users[4].Active {
		t.Fatal("inactive user reported active")
	}
	if !snap.Users[5].Active {
		t.Fatal("a user without the active flag is active")
	}
	if len(snap.Groups) != 2 {
		t.Fatalf("groups = %v", snap.Groups)
	}

	// The snapshot drives a directory sync end to end.
	d := NewDirectory(nil)
	res := d.Sync(context.Background(), p)
	if res.Failed || res.Created != 6 {
		t.Fatalf("sync: %+v", res)
	}
	if err := d.CanReceiveGrant("group:empty"); err != nil {
		t.Fatalf("an empty group from the provider must be grantable: %v", err)
	}

	byID := SCIMProvider{BaseURL: srv.URL + "/scim/v2", Token: "scim-secret", UserIDAttribute: "id"}
	snap, err = byID.Snapshot(context.Background())
	if err != nil || snap.Users[0].ID != "r0" {
		t.Fatalf("id attribute: %v %v", snap.Users, err)
	}
}

func TestSCIMProviderErrors(t *testing.T) {
	srv := scimServer(t, nil, nil)
	if _, err := (SCIMProvider{BaseURL: srv.URL + "/scim/v2", Token: "wrong"}).Snapshot(context.Background()); err == nil {
		t.Fatal("a refused request must fail the snapshot")
	}
	if _, err := (SCIMProvider{}).Snapshot(context.Background()); err == nil {
		t.Fatal("a missing base URL must fail")
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("not json")) }))
	defer bad.Close()
	if _, err := (SCIMProvider{BaseURL: bad.URL}).Snapshot(context.Background()); err == nil {
		t.Fatal("a malformed answer must fail the snapshot")
	}
	bad.Close()
	if _, err := (SCIMProvider{BaseURL: bad.URL}).Snapshot(context.Background()); err == nil {
		t.Fatal("an unreachable provider must fail the snapshot")
	}

	// A failing provider removes nobody.
	d := NewDirectory(nil)
	d.Sync(context.Background(), StaticProvider{Snap: Snapshot{Users: []SnapshotUser{{ID: "alice", Active: true}}}})
	res := d.Sync(context.Background(), SCIMProvider{BaseURL: bad.URL})
	if !res.Failed || !d.IsActiveUser("alice") {
		t.Fatalf("failed sync must keep users: %+v", res)
	}
}
