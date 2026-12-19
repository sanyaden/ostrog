package uploads

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// The access key and secret of the examples in the S3 documentation. Split so that a
// scanner does not take them for live credentials.
var (
	docAccess = "AKIA" + "IOSFODNN7EXAMPLE"
	docSecret = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
)

// The "GET Object" example of the Signature Version 4 documentation for S3: the first
// ten bytes of test.txt in examplebucket, on 24 May 2013.
func TestSignatureMatchesThePublishedExample(t *testing.T) {
	s, err := NewS3(S3Config{Endpoint: "https://s3.amazonaws.com", Bucket: "examplebucket", VirtualHost: true, AccessKey: docAccess, SecretKey: docSecret})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	req.Header.Set("Range", "bytes=0-9")
	s.sign(req, emptyHash, time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	want := "AWS4-HMAC-SHA256 Credential=" + docAccess + "/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("\n%s\n%s", got, want)
	}
}

// bucket is a stand-in object store: it keeps objects in memory and accepts a request
// only when its signature is the one this package's signer gives for it (the signer is
// checked against the published example above) and the declared checksum is the body's.
type bucket struct {
	mu      sync.Mutex
	objects map[string][]byte
	secret  string
	paths   []string
	fail    int
}

func (b *bucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.paths = append(b.paths, r.Method+" "+r.Host+r.URL.Path)
	if b.fail != 0 {
		http.Error(w, "<Error><Code>SlowDown</Code></Error>", b.fail)
		return
	}
	body, _ := io.ReadAll(r.Body)
	sum := sha256.Sum256(body)
	auth := r.Header.Get("Authorization")
	when, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	access := strings.TrimPrefix(strings.SplitN(auth, "/", 2)[0], "AWS4-HMAC-SHA256 Credential=")
	check, _ := NewS3(S3Config{Endpoint: "http://" + r.Host, Bucket: "files", AccessKey: access, SecretKey: b.secret})
	again, _ := http.NewRequest(r.Method, "http://"+r.Host+r.URL.Path, nil)
	check.sign(again, r.Header.Get("X-Amz-Content-Sha256"), when)
	if err != nil || auth == "" || again.Header.Get("Authorization") != auth || hex.EncodeToString(sum[:]) != r.Header.Get("X-Amz-Content-Sha256") {
		http.Error(w, "<Error><Code>SignatureDoesNotMatch</Code></Error>", http.StatusForbidden)
		return
	}
	switch r.Method {
	case http.MethodPut:
		if int64(len(body)) != r.ContentLength {
			http.Error(w, "length", http.StatusBadRequest)
			return
		}
		b.objects[r.URL.Path] = body
	case http.MethodGet:
		data, ok := b.objects[r.URL.Path]
		if !ok {
			http.Error(w, "<Error><Code>NoSuchKey</Code></Error>", http.StatusNotFound)
			return
		}
		_, _ = w.Write(data)
	case http.MethodDelete:
		delete(b.objects, r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	}
}

func TestTheS3Store(t *testing.T) {
	b := &bucket{objects: map[string][]byte{}, secret: "s3cr3t-of-the-test"}
	srv := httptest.NewServer(b)
	defer srv.Close()
	s, err := NewS3(S3Config{Endpoint: srv.URL + "/", Bucket: "files", Prefix: "ostrog/uploads/", AccessKey: "tester", SecretKey: b.secret})
	if err != nil {
		t.Fatal(err)
	}
	const key = "0123456789abcdef0123456789abcdef"
	// Scenario: S3-compatible backend - the bytes are an object under the prefix, and come back the same.
	n, sum, err := s.Put(ctx, key, strings.NewReader("hello"), 5)
	if err != nil || n != 5 || sum != "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" {
		t.Fatalf("%d %s %v", n, sum, err)
	}
	if string(b.objects["/files/ostrog/uploads/"+key]) != "hello" {
		t.Fatalf("%v", b.objects)
	}
	body, err := s.Open(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(body)
	_ = body.Close()
	if string(got) != "hello" {
		t.Fatalf("%q", got)
	}
	// Scenario: Size limit - nothing is stored, and nothing is sent.
	calls := len(b.paths)
	if _, _, err := s.Put(ctx, "ffffffffffffffffffffffffffffffff", strings.NewReader("hello!"), 5); !errors.Is(err, ErrTooLarge) || len(b.paths) != calls || len(b.objects) != 1 {
		t.Fatalf("%v", err)
	}
	if _, _, err := s.Put(ctx, "ffffffffffffffffffffffffffffffff", failing{}, 5); err == nil {
		t.Fatal("a reader that fails")
	}
	// A key is never a path.
	for _, bad := range []string{"", "../x", "a/b", key + "0"} {
		if _, _, err := s.Put(ctx, bad, strings.NewReader("x"), 5); err == nil {
			t.Errorf("Put %q", bad)
		}
		if _, err := s.Open(ctx, bad); err == nil {
			t.Errorf("Open %q", bad)
		}
		if err := s.Delete(ctx, bad); err == nil {
			t.Errorf("Delete %q", bad)
		}
	}
	// Scenario: Removal - the object is removed; removing what is gone is not an error.
	if err := s.Delete(ctx, key); err != nil || len(b.objects) != 0 {
		t.Fatalf("%v", err)
	}
	if err := s.Delete(ctx, key); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open(ctx, key); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("%v", err)
	}
	// Scenario: Wrong credentials - the error names the store, not the secret.
	wrong, _ := NewS3(S3Config{Endpoint: srv.URL, Bucket: "files", AccessKey: "tester", SecretKey: "not-the-secret"})
	_, _, err = wrong.Put(ctx, key, strings.NewReader("x"), 5)
	if err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "bucket files") || strings.Contains(err.Error(), "not-the-secret") || len(b.objects) != 0 {
		t.Fatalf("%v", err)
	}
	b.fail = http.StatusServiceUnavailable
	if err := s.Delete(ctx, key); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("%v", err)
	}
	b.fail = 0
	// The bucket as a host name, as AWS S3 prefers.
	host := strings.TrimPrefix(srv.URL, "http://")
	virtual, _ := NewS3(S3Config{Endpoint: srv.URL, Bucket: "files", VirtualHost: true, AccessKey: "tester", SecretKey: b.secret})
	if u, _ := virtual.address(key); u.Host != "files."+host || u.Path != "/"+key {
		t.Fatal(u)
	}
	// Scenario: Store unreachable.
	srv.Close()
	if _, _, err := s.Put(ctx, key, strings.NewReader("x"), 5); err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("%v", err)
	}
}

func TestS3Configuration(t *testing.T) {
	good := S3Config{Endpoint: "https://minio.example.com:9000", Bucket: "ostrog-files", AccessKey: "a", SecretKey: "b"}
	s, err := NewS3(good)
	if err != nil || s.cfg.Region != "us-east-1" || s.cfg.HTTP == nil {
		t.Fatalf("%+v %v", s, err)
	}
	for name, change := range map[string]func(*S3Config){
		"no endpoint":      func(c *S3Config) { c.Endpoint = "" },
		"not http":         func(c *S3Config) { c.Endpoint = "ftp://x" },
		"a path":           func(c *S3Config) { c.Endpoint = "https://x/bucket" },
		"a query":          func(c *S3Config) { c.Endpoint = "https://x?a=b" },
		"a password":       func(c *S3Config) { c.Endpoint = "https://u:p@x" },
		"unparsable":       func(c *S3Config) { c.Endpoint = "https://x:port" },
		"bucket":           func(c *S3Config) { c.Bucket = "My_Bucket" },
		"no bucket":        func(c *S3Config) { c.Bucket = "" },
		"prefix":           func(c *S3Config) { c.Prefix = "../x/" },
		"prefix, no slash": func(c *S3Config) { c.Prefix = "uploads" },
		"no access key":    func(c *S3Config) { c.AccessKey = "" },
		"no secret":        func(c *S3Config) { c.SecretKey = "" },
	} {
		c := good
		change(&c)
		if _, err := NewS3(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The whole service on the S3 store: upload, read back, delete, remove.
func TestUploadsOnTheS3Store(t *testing.T) {
	b := &bucket{objects: map[string][]byte{}, secret: "s3cr3t-of-the-test"}
	srv := httptest.NewServer(b)
	defer srv.Close()
	e := sqlite(t)
	var err error
	if e.Store, err = NewS3(S3Config{Endpoint: srv.URL, Bucket: "files", AccessKey: "tester", SecretKey: b.secret}); err != nil {
		t.Fatal(err)
	}
	f, err := e.Upload(ctx, ann, Request{Schema: "lake.docs", FileName: "prices.csv"}, strings.NewReader("a,b\n"))
	if err != nil || len(b.objects) != 1 {
		t.Fatalf("%+v %v", f, err)
	}
	_, body, err := e.Open(ctx, ann, f.Object)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(body)
	_ = body.Close()
	if string(got) != "a,b\n" {
		t.Fatalf("%q", got)
	}
	// Scenario: Store unreachable - no object is registered and no row is kept.
	b.fail = http.StatusServiceUnavailable
	if _, err := e.Upload(ctx, ann, Request{Schema: "lake.docs", FileName: "late.csv"}, strings.NewReader("x")); err == nil {
		t.Fatal("the store is down")
	}
	if _, ok := e.reg.Get("lake.docs.late"); ok || e.taken(ctx, "lake.docs.late") {
		t.Fatal("something was kept")
	}
	b.fail = 0
	e.Grace = time.Hour
	now := time.Now()
	e.SetClock(func() time.Time { return now })
	if _, err := e.Delete(ctx, ann, f.Object); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Hour)
	if n, err := e.Purge(ctx); err != nil || n != 1 || len(b.objects) != 0 {
		t.Fatalf("%d %v %v", n, err, b.objects)
	}
}
