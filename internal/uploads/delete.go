package uploads

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/sanyaden/ostrog/internal/model"
)

// DefaultGrace is how long a deleted file can be restored when the configuration says nothing.
const DefaultGrace = 7 * 24 * time.Hour

// Deleted is a file that was deleted and can still be restored.
type Deleted struct {
	File
	DeletedAt  time.Time `json:"deleted"`
	DeletedBy  string    `json:"deleted_by"`
	PurgeAfter time.Time `json:"purge_after"`
}

// Errors of deleting and restoring.
var (
	ErrNotYours = errors.New("only the file's owner or a holder of MANAGE may do this")
	ErrGone     = errors.New("the file can no longer be restored")
)

func (s *Service) grace() time.Duration {
	if s.Grace > 0 {
		return s.Grace
	}
	return DefaultGrace
}

// mayDelete reports whether p is the file's owner or holds MANAGE on it.
func (s *Service) mayDelete(p model.Principal, object, owner string) bool {
	if p.Kind != model.KindUser || p.OnBehalfOf != nil {
		return false
	}
	return p.Matches(owner) || s.Authz.Grants.MayManage(p, object)
}

// MayDelete reports whether p may delete the uploaded file, for the object's page.
func (s *Service) MayDelete(ctx context.Context, p model.Principal, object string) bool {
	f, err := s.Get(ctx, p, object)
	return err == nil && s.mayDelete(p, object, f.Owner)
}

// Delete closes an uploaded file at once: it leaves the catalog and nobody can read it.
// Its bytes are kept until the grace period ends, and until then it can be restored.
// The deletion is on record before it happens; when the record cannot be written,
// nothing is deleted. It returns when the file will be removed for good.
func (s *Service) Delete(ctx context.Context, p model.Principal, object string) (time.Time, error) {
	f, err := s.Get(ctx, p, object)
	if err != nil {
		return time.Time{}, err
	}
	if !s.mayDelete(p, object, f.Owner) {
		if err := s.record(ctx, "upload.delete_refused", p, object, "deny", "neither the owner nor a holder of MANAGE"); err != nil {
			return time.Time{}, err
		}
		return time.Time{}, ErrNotYours
	}
	now := s.now().UTC()
	until := now.Add(s.grace())
	if err := s.record(ctx, "upload.delete", p, object, "allow", "can be restored until "+until.Format(time.RFC3339)); err != nil {
		return time.Time{}, err
	}
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE uploads SET deleted = ?, deleted_by = ?, purge_after = ? WHERE object = ? AND deleted = ''`),
		now.Format(tsLayout), p.Ref(), until.Format(tsLayout), object)
	if err != nil {
		return time.Time{}, fmt.Errorf("uploads: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return time.Time{}, ErrNotFound // someone else deleted it first
	}
	s.close(object)
	return until, nil
}

const deletedColumns = columns + `, deleted, deleted_by, purge_after`

func scanDeleted(row interface{ Scan(...any) error }) (Deleted, error) {
	var d Deleted
	var created, deleted, until string
	if err := row.Scan(&d.Object, &d.FileName, &d.Size, &d.SHA256, &d.class, &d.Owner, &d.key, &d.description, &created, &deleted, &d.DeletedBy, &until); err != nil {
		return Deleted{}, err
	}
	var err error
	for _, t := range []struct {
		into *time.Time
		text string
	}{{&d.Created, created}, {&d.DeletedAt, deleted}, {&d.PurgeAfter, until}} {
		if *t.into, err = time.Parse(tsLayout, t.text); err != nil {
			return Deleted{}, fmt.Errorf("uploads: stored time of %s: %w", d.Object, err)
		}
	}
	return d, nil
}

// waiting returns the deleted files whose bytes are still kept, oldest deletion first.
func (s *Service) waiting(ctx context.Context) ([]Deleted, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+deletedColumns+` FROM uploads WHERE deleted <> '' AND store_key <> '' ORDER BY deleted, id`)
	if err != nil {
		return nil, fmt.Errorf("uploads: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Deleted
	for rows.Next() {
		d, err := scanDeleted(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("uploads: %w", err)
	}
	return out, nil
}

// ListDeleted returns the deleted files that p may restore: their own, and those they
// hold MANAGE on.
func (s *Service) ListDeleted(ctx context.Context, p model.Principal) ([]Deleted, error) {
	all, err := s.waiting(ctx)
	if err != nil {
		return nil, err
	}
	now := s.now()
	out := []Deleted{}
	for _, d := range all {
		if d.PurgeAfter.After(now) && s.mayDelete(p, d.Object, d.Owner) {
			out = append(out, d)
		}
	}
	return out, nil
}

// Restore brings a deleted file back within the grace period, with the class,
// description and tags it had. The restore is on record before it happens.
func (s *Service) Restore(ctx context.Context, p model.Principal, object string) (File, error) {
	d, err := scanDeleted(s.db.QueryRowContext(ctx, s.q(`SELECT `+deletedColumns+` FROM uploads WHERE object = ? AND deleted <> ''`), object))
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !s.mayDelete(p, object, d.Owner)) {
		// A deleted file is shown only to those who may restore it.
		return File{}, ErrNotFound
	}
	if err != nil {
		return File{}, err
	}
	if d.key == "" || !d.PurgeAfter.After(s.now()) {
		return File{}, ErrGone
	}
	if err := s.record(ctx, "upload.restore", p, object, "allow", ""); err != nil {
		return File{}, err
	}
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE uploads SET deleted = '', deleted_by = '', purge_after = '' WHERE object = ? AND deleted <> '' AND store_key <> ''`), object)
	if err != nil {
		return File{}, fmt.Errorf("uploads: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return File{}, ErrGone
	}
	if err := s.register(d.File); err != nil {
		return File{}, err
	}
	return d.File, nil
}

// Purge removes for good the files whose grace period has ended: the bytes go, and the
// row stays without them, so the name is not given to another object whose history
// would then mix with this one's. Each removal is on record before it happens. It
// returns how many files were removed.
func (s *Service) Purge(ctx context.Context) (int, error) {
	all, err := s.waiting(ctx)
	if err != nil {
		return 0, err
	}
	now := s.now()
	n := 0
	for _, d := range all {
		if d.PurgeAfter.After(now) {
			continue
		}
		if s.Record != nil {
			detail := fmt.Sprintf("%s, %d bytes, sha256 %s, deleted by %s", d.FileName, d.Size, d.SHA256, d.DeletedBy)
			if err := s.Record(ctx, "upload.purge", "ostrog", d.Object, "allow", detail); err != nil {
				return n, fmt.Errorf("%w: %w", ErrAudit, err)
			}
		}
		if err := s.Store.Delete(ctx, d.key); err != nil {
			return n, err
		}
		if _, err := s.db.ExecContext(ctx, s.q(`UPDATE uploads SET store_key = '' WHERE object = ?`), d.Object); err != nil {
			return n, fmt.Errorf("uploads: %w", err)
		}
		s.Authz.Grants.ForgetOwner(d.Object, d.Owner)
		n++
	}
	return n, nil
}
