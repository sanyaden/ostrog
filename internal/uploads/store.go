package uploads

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

// Store keeps the bytes of uploaded files. Keys are chosen by ostrog, never by a caller.
type Store interface {
	// Put stores what r yields under key and reports its size and SHA-256. It fails
	// with ErrTooLarge, storing nothing, when r yields more than limit bytes.
	Put(ctx context.Context, key string, r io.Reader, limit int64) (size int64, sum string, err error)
	// Open returns the bytes stored under key.
	Open(ctx context.Context, key string) (io.ReadCloser, error)
	// Delete removes what is stored under key. A key that holds nothing is not an error.
	Delete(ctx context.Context, key string) error
}

// ErrTooLarge is returned for a file over the size limit.
var ErrTooLarge = errors.New("the file is over the size limit")

var validKey = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Dir is a Store in a directory of the machine ostrog runs on.
type Dir struct{ root string }

// NewDir returns a store in dir, creating it when it does not exist. The directory is
// for ostrog alone: its files are readable only by the user ostrog runs as.
func NewDir(dir string) (*Dir, error) {
	if dir == "" {
		return nil, errors.New("uploads: no directory is configured")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("uploads: %w", err)
	}
	return &Dir{root: dir}, nil
}

func (d *Dir) path(key string) (string, error) {
	if !validKey.MatchString(key) {
		return "", fmt.Errorf("uploads: invalid key %q", key)
	}
	return filepath.Join(d.root, key), nil
}

// Put writes to a temporary file and renames it into place, so a reader never sees a
// file that is half written.
func (d *Dir) Put(_ context.Context, key string, r io.Reader, limit int64) (int64, string, error) {
	path, err := d.path(key)
	if err != nil {
		return 0, "", err
	}
	tmp, err := os.CreateTemp(d.root, ".incoming-*")
	if err != nil {
		return 0, "", fmt.Errorf("uploads: %w", err)
	}
	keep := false
	defer func() {
		_ = tmp.Close()
		if !keep {
			_ = os.Remove(tmp.Name())
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, limit+1))
	if err != nil {
		return 0, "", fmt.Errorf("uploads: %w", err)
	}
	if n > limit {
		return 0, "", ErrTooLarge
	}
	if err := tmp.Sync(); err != nil {
		return 0, "", fmt.Errorf("uploads: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return 0, "", fmt.Errorf("uploads: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return 0, "", fmt.Errorf("uploads: %w", err)
	}
	keep = true
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// Open returns the file stored under key.
func (d *Dir) Open(_ context.Context, key string) (io.ReadCloser, error) {
	path, err := d.path(key)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path) // #nosec G304 -- the key is 32 hex digits that ostrog generated, joined to its own directory
	if err != nil {
		return nil, fmt.Errorf("uploads: %w", err)
	}
	return f, nil
}

// Delete removes the file stored under key.
func (d *Dir) Delete(_ context.Context, key string) error {
	path, err := d.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("uploads: %w", err)
	}
	return nil
}
