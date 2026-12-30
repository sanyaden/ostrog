// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/hmac"
	"crypto/md5" // #nosec G501 -- what an ETag is
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
)

// SourceStoreEnv names a running S3-compatible store to test against as well, such as
// http://testuser:secret@127.0.0.1:9000. Its bucket "ostrog-source-test" is filled anew.
const SourceStoreEnv = "OSTROG_TEST_S3"

// store is a bucket a test fills: one in memory, or one in a real store.
type store struct {
	endpoint, access, secret string
	put                      func(key, body string)
	remove                   func(key string)
	down                     func(bool)
}

func memoryStore(t *testing.T) store {
	var mu sync.Mutex
	files, down := map[string]string{}, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method != http.MethodGet {
			t.Errorf("a source is only read: %s %s", r.Method, r.URL)
		}
		if down || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=reader/") {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		key := strings.TrimPrefix(r.URL.Path, "/ostrog-source-test")
		if key != "" {
			body, ok := files[key[1:]]
			if !ok {
				http.Error(w, "gone", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			_, _ = io.WriteString(w, body)
			return
		}
		// Two files on a page, so that the listing is followed.
		q := r.URL.Query()
		var keys []string
		for k := range files {
			if strings.HasPrefix(k, q.Get("prefix")) && k > q.Get("continuation-token") {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		more := len(keys) > 2
		if more {
			keys = keys[:2]
		}
		_, _ = fmt.Fprintf(w, "<ListBucketResult><IsTruncated>%v</IsTruncated>", more)
		for _, k := range keys {
			sum := md5.Sum([]byte(files[k])) // #nosec G401 -- what an ETag is
			_, _ = io.WriteString(w, "<Contents><Key>")
			_ = xml.EscapeText(w, []byte(k))
			_, _ = fmt.Fprintf(w, "</Key><Size>%d</Size><ETag>%x</ETag><LastModified>2026-12-01T10:00:00.000Z</LastModified></Contents>", len(files[k]), sum)
		}
		if more {
			_, _ = io.WriteString(w, "<NextContinuationToken>")
			_ = xml.EscapeText(w, []byte(keys[1]))
			_, _ = io.WriteString(w, "</NextContinuationToken>")
		}
		_, _ = io.WriteString(w, "</ListBucketResult>")
	}))
	t.Cleanup(srv.Close)
	locked := func(f func()) { mu.Lock(); f(); mu.Unlock() }
	return store{endpoint: srv.URL, access: "reader", secret: "reader-secret", put: func(k, b string) { locked(func() { files[k] = b }) },
		remove: func(k string) { locked(func() { delete(files, k) }) }, down: func(v bool) { locked(func() { down = v }) }}
}

// realStore fills a bucket in a running store with requests signed here, on their own:
// what the source reads was not written by the code under test.
func realStore(t *testing.T, address string) store {
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := u.User.Password()
	s := store{endpoint: "http://" + u.Host, access: u.User.Username(), secret: secret}
	call := func(method, key, body string) int {
		const bucket = "/ostrog-source-test"
		var esc strings.Builder
		for _, c := range []byte(key) {
			if strings.IndexByte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.~/", c) >= 0 {
				esc.WriteByte(c)
			} else {
				fmt.Fprintf(&esc, "%%%02X", c)
			}
		}
		path := bucket
		if key != "" {
			path += "/" + esc.String()
		}
		req, err := http.NewRequest(method, s.endpoint+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		stamp, day := now.Format("20060102T150405Z"), now.Format("20060102")
		sum := func(b string) string { h := sha256.Sum256([]byte(b)); return hex.EncodeToString(h[:]) }
		mac := func(k []byte, v string) []byte { m := hmac.New(sha256.New, k); m.Write([]byte(v)); return m.Sum(nil) }
		req.Header.Set("X-Amz-Date", stamp)
		req.Header.Set("X-Amz-Content-Sha256", sum(body))
		canonical := method + "\n" + path + "\n\nhost:" + u.Host + "\nx-amz-content-sha256:" + sum(body) + "\nx-amz-date:" + stamp + "\n\nhost;x-amz-content-sha256;x-amz-date\n" + sum(body)
		scope := day + "/us-east-1/s3/aws4_request"
		k := mac(mac(mac(mac([]byte("AWS4"+secret), day), "us-east-1"), "s3"), "aws4_request")
		req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+s.access+"/"+scope+", SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="+hex.EncodeToString(mac(k, "AWS4-HMAC-SHA256\n"+stamp+"\n"+scope+"\n"+sum(canonical))))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := call("PUT", "", ""); code != 200 && code != 409 {
		t.Fatalf("bucket: %d", code)
	}
	s.put = func(k, b string) {
		if code := call("PUT", k, b); code != 200 {
			t.Fatalf("%s: %d", k, code)
		}
	}
	s.remove = func(k string) { call("DELETE", k, "") }
	return s
}

func TestFilesOfAConnectedBucket(t *testing.T) { connected(t, memoryStore(t)) }

func TestFilesOfARealStore(t *testing.T) {
	address := os.Getenv(SourceStoreEnv)
	if address == "" {
		t.Skipf("set %s to run this test against a running store", SourceStoreEnv)
	}
	connected(t, realStore(t, address))
}

func connected(t *testing.T, s store) {
	const odd = "docs/Звіти 2026/Кошторис №1 (чернетка) + правки & ціни=100%.csv"
	files := map[string]string{
		odd: "місто,сума\nКиїв,10\n", "docs/Звіти 2026/план/readme.txt": "привіт", "docs/HR/cv.txt": "secret", "docs/top.md": "# Top", "docs/web/a.csv": "x\n1\n",
		"docs/.hidden/x.txt": "no", "docs/web/_delta_log/0.json": "{}", "other/outside.txt": "no",
	}
	for k, b := range files {
		s.put(k, b)
	}
	t.Setenv("SRC_KEY", s.access)
	t.Setenv("SRC_SECRET", s.secret)
	e := newEnv(t, "discover_catalogs: [main]", "discover_catalogs: []", "admin_token_env: OSTROG_ADMIN_TOKEN", uploadsOn+
		"\nfile_sources:\n  - {name: archive, endpoint: '"+s.endpoint+"', bucket: ostrog-source-test, folder: docs, access_key_env: SRC_KEY, secret_key_env: SRC_SECRET, catalog: files, owner: 'user:alice', schemas: {HR: files.people}}")
	alice, dave := e.token("user:alice"), e.token("user:dave")
	if _, err := e.rt.Discover(t.Context()); err == nil && len(e.rt.Unsorted()) != 0 {
		t.Fatal("before the listeners answer the bucket is left alone")
	}
	e.rt.Serving.Store(true)
	res, err := e.rt.Discover(t.Context())
	if err != nil || len(res.Failed) != 0 || len(res.Unclassified) != 5 || res.Registered != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	// Everything waits for a class, under names people know, and nobody sees it.
	_, out := e.do("GET", "/v1/unsorted", alice, "")
	if got := names(out["groups"], "schema"); got != "files.people,files.root,files.web,files.zvity_2026" {
		t.Fatal(got)
	}
	last := out["groups"].([]any)[3].(map[string]any)
	if last["source"] != "s3" || !strings.Contains(names(last["objects"], "title"), "Кошторис №1 (чернетка)") {
		t.Fatalf("%v", last)
	}
	if _, out := e.do("GET", "/v1/files", alice, ""); len(out["files"].([]any)) != 0 {
		t.Fatalf("%v", out)
	}
	for schema, class := range map[string]string{"files.zvity_2026": "internal", "files.web": "public"} {
		if code, out := e.do("PATCH", "/v1/schemas/"+schema, alice, `{"data_class":"`+class+`"}`); code != 200 || out["total"] == float64(0) {
			t.Fatalf("%s: %d %v", schema, code, out)
		}
	}
	_, out = e.do("GET", "/v1/files", alice, "")
	byName := map[string]map[string]any{}
	for _, x := range out["files"].([]any) {
		f := x.(map[string]any)
		byName[f["file_name"].(string)] = f
	}
	f := byName["Кошторис №1 (чернетка) + правки & ціни=100%.csv"]
	if len(byName) != 3 || f == nil || f["source"] != "archive" || f["may_edit"] != false || f["may_delete"] != false || f["owned_by"] != "user:alice" || f["kind"] != "data" || byName["readme.txt"]["folder"] != "план" {
		t.Fatalf("%v", out)
	}
	object := f["object"].(string)
	path := "/v1/files/" + object
	// It is read where it lies, and found by its column.
	if code, text := getText(t, e.srv.URL+path, alice); code != 200 || text != files[odd] {
		t.Fatalf("%d %q", code, text)
	}
	if _, v := e.do("GET", path+"/preview", alice, ""); v["kind"] != "table" || names(v["columns"], "") != "місто,сума" {
		t.Fatalf("%v", v)
	}
	if _, out := e.do("GET", "/v1/catalog/search?q=сума", alice, ""); out["total"] != float64(1) {
		t.Fatalf("%v", out)
	}
	if recs := e.audit(audit.Filter{Action: "upload.read"}); len(recs) != 1 || recs[0].Object != object || recs[0].Actor != "user:alice" {
		t.Fatalf("%+v", recs)
	}
	if recs := e.audit(audit.Filter{Action: "object.register", Object: object}); len(recs) != 0 {
		t.Fatal("thousands of files are on record as one run")
	}
	// Rights are Ostrog's: nobody else sees it until they are given.
	if code, _ := e.do("GET", path, dave, ""); code != 404 {
		t.Fatal(code)
	}
	if code, _ := e.do("POST", "/v1/access/files.zvity_2026/grant", alice, `{"grantee":"user:dave","privileges":["BROWSE","SELECT"]}`); code != 200 {
		t.Fatal(code)
	}
	if code, _ := getText(t, e.srv.URL+path, dave); code != 200 {
		t.Fatal(code)
	}
	// The bucket is never written to.
	for name, c := range map[string][3]string{"delete": {"DELETE", path, ""}, "move": {"PATCH", path, `{"folder":"x"}`}, "replace": {"PUT", path + "/contents?file=a.csv", "x"}} {
		if code, out := e.do(c[0], c[1], alice, c[2]); code != 403 {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	if code, out := e.do("GET", path+"/contents", alice, ""); code != 200 || len(out["contents"].([]any)) != 1 {
		t.Fatalf("%d %v", code, out)
	}
	if code, page := e.do("GET", "/v1/catalog/objects/"+object, alice, ""); code != 200 || page["format"] != "data" || page["file"].(map[string]any)["source"] != "archive" {
		t.Fatalf("%d %v", code, page)
	}
	// The next run follows the bucket: a changed file, a new one, one that is gone.
	s.put(odd, "місто\nЛьвів\n")
	s.put("docs/web/new.txt", "n")
	s.remove("docs/web/a.csv")
	if code, _ := getText(t, e.srv.URL+"/v1/files/"+byName["a.csv"]["object"].(string), alice); code != 404 {
		t.Fatalf("removed since it was listed: %d", code)
	}
	if res, err := e.rt.Discover(t.Context()); err != nil || res.Registered != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	if o, _ := e.rt.Objects.Get(object); len(o.Columns) != 1 {
		t.Fatalf("%+v", o.Columns)
	}
	if _, ok := e.rt.Objects.Get(byName["a.csv"]["object"].(string)); ok {
		t.Fatal("a file that is gone is closed")
	}
	if s.down != nil {
		s.down(true)
		if res, err := e.rt.Discover(t.Context()); err != nil || len(res.Failed) != 1 || len(e.rt.Unsorted()) != 2 {
			t.Fatalf("a store that is down keeps what was known: %+v %v", res, err)
		}
		if code, _ := e.do("GET", path, alice, ""); code != http.StatusServiceUnavailable {
			t.Fatal(code)
		}
	}
}
