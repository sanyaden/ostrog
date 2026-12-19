//go:build integration

package integration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/uploads"
)

// The S3 store for uploaded files against the real object store of the local stack.
func TestS3StoreAgainstARealObjectStore(t *testing.T) {
	cfg := uploads.S3Config{
		Endpoint:  env("OBJECT_STORE_URL", "http://127.0.0.1:9000"),
		Bucket:    "ostrog-uploads",
		Prefix:    "integration/",
		AccessKey: env("OBJECT_STORE_ACCESS_KEY", "ostrog-dev"),
		SecretKey: env("OBJECT_STORE_SECRET_KEY", "ostrog-dev-only"),
	}
	store, err := uploads.NewS3(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	key := hex.EncodeToString(raw)
	content := strings.Repeat("ostrog,object,store\n", 5000) // 100 KB

	// The object store has no health check in the stack: give it a moment to come up.
	var n int64
	var sum string
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(2 * time.Second) {
		n, sum, err = store.Put(ctx, key, strings.NewReader(content), int64(len(content)))
		if err == nil || time.Now().After(deadline) {
			break
		}
	}
	if err != nil || n != int64(len(content)) || len(sum) != 64 {
		t.Fatalf("put: %d %s %v", n, sum, err)
	}
	body, err := store.Open(ctx, key)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	got, _ := io.ReadAll(body)
	_ = body.Close()
	if string(got) != content {
		t.Fatalf("the bytes came back different: %d of %d", len(got), len(content))
	}
	if _, _, err := store.Put(ctx, key, strings.NewReader(content), 10); !errors.Is(err, uploads.ErrTooLarge) {
		t.Fatalf("over the limit: %v", err)
	}
	if err := store.Delete(ctx, key); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := store.Delete(ctx, key); err != nil {
		t.Fatalf("deleting what is gone: %v", err)
	}
	if _, err := store.Open(ctx, key); err == nil {
		t.Fatal("the object is still there")
	}
	// Wrong credentials are refused by the store, and the error does not carry the secret.
	cfg.SecretKey = "not-the-secret-of-the-stack"
	wrong, _ := uploads.NewS3(cfg)
	if _, _, err := wrong.Put(ctx, key, strings.NewReader("x"), 10); err == nil || strings.Contains(err.Error(), cfg.SecretKey) {
		t.Fatalf("wrong credentials: %v", err)
	}
}
