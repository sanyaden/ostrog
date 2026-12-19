package uploads

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

// S3Config says where an S3-compatible object store is and how to reach it. MinIO, Ceph
// and AWS S3 speak this protocol.
type S3Config struct {
	// Endpoint is the store's address, for example https://minio.example.com:9000 or
	// https://s3.eu-central-1.amazonaws.com.
	Endpoint string
	// Region is the region the requests are signed for. MinIO accepts any; "us-east-1"
	// is used when it is empty.
	Region string
	Bucket string
	// Prefix is put in front of every object key, for example "ostrog/uploads/".
	Prefix string
	// VirtualHost addresses the bucket as a host name (bucket.endpoint), as AWS S3
	// prefers. Without it the bucket is the first part of the path, as MinIO and Ceph
	// expect by default.
	VirtualHost bool
	AccessKey   string
	SecretKey   string
	// HTTP is the client to use. When nil, one that gives the store 60 seconds to start
	// answering and sets no limit on how long a file takes to travel.
	HTTP *http.Client
}

// S3 is a Store in a bucket of an S3-compatible object store. It signs its requests
// with AWS Signature Version 4 and uses three operations: put, get and delete an object.
type S3 struct {
	cfg  S3Config
	base *url.URL
	now  func() time.Time
}

var (
	validBucket = regexp.MustCompile(`^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$`)
	validPrefix = regexp.MustCompile(`^([A-Za-z0-9_\-]+/)*$`)
)

// NewS3 checks the configuration and returns the store. It does not call the store.
func NewS3(cfg S3Config) (*S3, error) {
	u, err := url.Parse(cfg.Endpoint)
	switch {
	case err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil:
		return nil, errors.New("uploads: s3 endpoint must be an http or https address with no path, such as https://minio.example.com:9000")
	case !validBucket.MatchString(cfg.Bucket):
		return nil, fmt.Errorf("uploads: %q is not a bucket name", cfg.Bucket)
	case !validPrefix.MatchString(cfg.Prefix):
		return nil, fmt.Errorf("uploads: s3 prefix %q must be empty or folders of letters, digits, '_' and '-', each ending in '/'", cfg.Prefix)
	case cfg.AccessKey == "" || cfg.SecretKey == "":
		return nil, errors.New("uploads: the s3 store needs an access key and a secret key")
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	if cfg.HTTP == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.ResponseHeaderTimeout = 60 * time.Second
		cfg.HTTP = &http.Client{Transport: t}
	}
	u.Path = ""
	return &S3{cfg: cfg, base: u, now: time.Now}, nil
}

// address returns the URL of the object stored under key.
func (s *S3) address(key string) (*url.URL, error) {
	if !validKey.MatchString(key) {
		return nil, fmt.Errorf("uploads: invalid key %q", key)
	}
	u := *s.base
	if s.cfg.VirtualHost {
		u.Host = s.cfg.Bucket + "." + u.Host
		u.Path = "/" + s.cfg.Prefix + key
	} else {
		u.Path = "/" + s.cfg.Bucket + "/" + s.cfg.Prefix + key
	}
	return &u, nil
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// sign adds the AWS Signature Version 4 headers to req. Every header already on the
// request is signed, with the host and the two x-amz headers set here. The paths this
// store builds hold only characters that need no escaping, so the path is used as it is.
func (s *S3) sign(req *http.Request, payloadHash string, at time.Time) {
	stamp := at.UTC().Format("20060102T150405Z")
	day := stamp[:8]
	req.Header.Set("X-Amz-Date", stamp)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	headers := map[string]string{"host": req.URL.Host}
	names := []string{"host"}
	for name, values := range req.Header {
		n := strings.ToLower(name)
		headers[n] = strings.Join(values, ",")
		names = append(names, n)
	}
	sort.Strings(names)
	var canonical strings.Builder
	for _, n := range names {
		canonical.WriteString(n + ":" + strings.TrimSpace(headers[n]) + "\n")
	}
	signed := strings.Join(names, ";")
	request := strings.Join([]string{req.Method, req.URL.EscapedPath(), req.URL.RawQuery, canonical.String(), signed, payloadHash}, "\n")
	sum := sha256.Sum256([]byte(request))
	scope := day + "/" + s.cfg.Region + "/s3/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	key := hmacSHA256(hmacSHA256(hmacSHA256(hmacSHA256([]byte("AWS4"+s.cfg.SecretKey), day), s.cfg.Region), "s3"), "aws4_request")
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+s.cfg.AccessKey+"/"+scope+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(hmacSHA256(key, toSign)))
}

// do sends a signed request and returns the response when its status is one of ok.
// The error for any other answer names the store and the status, never the credentials.
func (s *S3) do(ctx context.Context, method, key string, body io.Reader, size int64, payloadHash string, ok ...int) (*http.Response, error) {
	u, err := s.address(key)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, fmt.Errorf("uploads: %w", err)
	}
	if body != nil {
		req.ContentLength = size
	}
	s.sign(req, payloadHash, s.now())
	res, err := s.cfg.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("uploads: the object store at %s did not answer: %w", s.base.Host, err)
	}
	for _, code := range ok {
		if res.StatusCode == code {
			return res, nil
		}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<16))
	_ = res.Body.Close()
	return nil, fmt.Errorf("uploads: the object store at %s answered %s to %s (bucket %s)", s.base.Host, res.Status, method, s.cfg.Bucket)
}

// Put spools what r yields to a temporary file, so that the size limit is enforced and
// the checksum is known before anything is sent, and then puts it as one object.
func (s *S3) Put(ctx context.Context, key string, r io.Reader, limit int64) (int64, string, error) {
	if _, err := s.address(key); err != nil {
		return 0, "", err
	}
	tmp, err := os.CreateTemp("", "ostrog-upload-*")
	if err != nil {
		return 0, "", fmt.Errorf("uploads: %w", err)
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, limit+1))
	if err != nil {
		return 0, "", fmt.Errorf("uploads: %w", err)
	}
	if n > limit {
		return 0, "", ErrTooLarge
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return 0, "", fmt.Errorf("uploads: %w", err)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	res, err := s.do(ctx, http.MethodPut, key, tmp, n, sum, http.StatusOK)
	if err != nil {
		return 0, "", err
	}
	_ = res.Body.Close()
	return n, sum, nil
}

// Open returns the object stored under key.
func (s *S3) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	res, err := s.do(ctx, http.MethodGet, key, nil, 0, emptyHash, http.StatusOK)
	if err != nil {
		return nil, err
	}
	return res.Body, nil
}

// Delete removes the object stored under key. A key that holds nothing is not an error.
func (s *S3) Delete(ctx context.Context, key string) error {
	res, err := s.do(ctx, http.MethodDelete, key, nil, 0, emptyHash, http.StatusNoContent, http.StatusOK, http.StatusNotFound)
	if err != nil {
		return err
	}
	return res.Body.Close()
}
