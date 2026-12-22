package changereq

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/sanyaden/ostrog/internal/changerules"
	"github.com/sanyaden/ostrog/internal/model"
)

// FieldDelete is the field of a request that asks to delete an uploaded file.
const FieldDelete = "file_delete"

// Files is what the service needs of the store of uploaded files.
type Files interface {
	// NeedsSecurity reports whether p, who may delete the file, has to wait for
	// security: the file's class is protected and p is not in the security group.
	// It fails when there is no such file or p may not delete it.
	NeedsSecurity(ctx context.Context, p model.Principal, object string) (bool, error)
	// Delete deletes the file at once on behalf of p.
	Delete(ctx context.Context, p model.Principal, object string) (time.Time, error)
	// DeleteApproved deletes the file after security approved the requester's ask.
	DeleteApproved(ctx context.Context, approver model.Principal, requester, note, object string) (time.Time, error)
	// Stored reports whether the file exists and is not deleted.
	Stored(ctx context.Context, object string) bool
}

// Removed is what became of an ask to delete a file.
type Removed struct {
	// Deleted says that the file was deleted at once; it can be restored until PurgeAfter.
	Deleted    bool       `json:"deleted"`
	PurgeAfter *time.Time `json:"purge_after,omitempty"`
	// Waiting is the request that waits for security when the file was not deleted.
	Waiting *Request `json:"waiting,omitempty"`
}

// DeleteFile deletes an uploaded file on behalf of p, who must be its owner or hold
// MANAGE on it. A file of a protected class is not deleted: the ask is stored as a
// request that waits for security, unless p is in the security group. Asking again
// while a request waits returns that request.
func (s *Service) DeleteFile(ctx context.Context, p model.Principal, object string) (Removed, error) {
	if s.Files == nil {
		return Removed{}, ErrNotFound
	}
	needs, err := s.Files.NeedsSecurity(ctx, p, object)
	if err != nil {
		return Removed{}, err
	}
	if !needs {
		until, err := s.Files.Delete(ctx, p, object)
		if err != nil {
			return Removed{}, err
		}
		return Removed{Deleted: true, PurgeAfter: &until}, nil
	}
	if r, ok, err := s.waitingDelete(ctx, object); err != nil {
		return Removed{}, err
	} else if ok {
		r.MayWithdraw = r.Requester == p.Ref()
		return Removed{Waiting: &r}, nil
	}
	res, _ := s.Authz.Objects.Get(object)
	r, err := s.wait(ctx, p, res, FieldDelete, nil, changerules.Decision{Outcome: changerules.Wait, Approver: changerules.ApproverSecurity, Rule: changerules.RuleFloorDelete})
	if err != nil {
		return Removed{}, err
	}
	return Removed{Waiting: &r}, nil
}

// waitingDelete returns the open request to delete the file, if there is one.
func (s *Service) waitingDelete(ctx context.Context, object string) (Request, bool, error) {
	r, err := scan(s.db.QueryRowContext(ctx, s.q(`SELECT `+columns+` FROM change_requests WHERE object = ? AND field = ? AND status = ? ORDER BY id LIMIT 1`), object, FieldDelete, Open))
	if errors.Is(err, sql.ErrNoRows) {
		return Request{}, false, nil
	}
	if err != nil {
		return Request{}, false, fmt.Errorf("change requests: %w", err)
	}
	return r, true, nil
}

// DeleteWaits reports whether deleting the file by p would wait for security, for the
// object's page.
func (s *Service) DeleteWaits(ctx context.Context, p model.Principal, object string) bool {
	if s.Files == nil {
		return false
	}
	needs, err := s.Files.NeedsSecurity(ctx, p, object)
	return err == nil && needs
}
