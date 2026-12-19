// Package changereq lets a person who may see an object, but not change it, ask for a
// change to its description or to one of its tags. A request goes to whoever answers for
// the object. Approving it applies the change as the approver and records the requester.
//
// Requests are kept in the same database as the audit log, so they outlive a restart and
// are shared by every process that uses it.
package changereq

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/tags"
)

// States of a request.
const (
	Open      = "open"
	Approved  = "approved"
	Rejected  = "rejected"
	Withdrawn = "withdrawn"
)

// Limits on what a request may hold.
const (
	MaxReason = 500
	MaxListed = 200
)

// Request is one asked-for change to one field of one object.
type Request struct {
	ID     int64  `json:"id"`
	Object string `json:"object"`
	Field  string `json:"field"` // "description" or "tag:<key>"
	// Value is the proposed value; nil proposes to remove the field's value.
	Value *string `json:"value,omitempty"`
	// Base is the field's value when the request was filed. An approval is refused
	// when the field no longer has it.
	Base      *string `json:"base,omitempty"`
	Reason    string  `json:"reason"`
	Requester string  `json:"requester"`
	// Assignee is who answers for the object: its owner, as a typed reference.
	Assignee string    `json:"assignee,omitempty"`
	Status   string    `json:"status"`
	Created  time.Time `json:"created"`
	// DecidedBy, Decided and DecisionReason are set once the request is closed.
	DecidedBy      string     `json:"decided_by,omitempty"`
	Decided        *time.Time `json:"decided,omitempty"`
	DecisionReason string     `json:"decision_reason,omitempty"`
	// Current is the field's value now. It is filled in when a request is shown.
	Current *string `json:"current,omitempty"`
}

// Errors a caller can tell apart.
var (
	ErrNotFound  = errors.New("there is no such request, or you may not see it")
	ErrForbidden = errors.New("you may not decide this request")
	ErrOwn       = errors.New("a request is decided by someone other than its requester")
	ErrClosed    = errors.New("the request is already closed")
	ErrStale     = errors.New("the field was changed after the request was filed")
	ErrInvalid   = errors.New("invalid request")
)

const tsLayout = "2006-01-02T15:04:05.000000000Z"

// Service files and decides requests.
type Service struct {
	Authz *authz.Authorizer
	// Record writes an audit record.
	Record func(action, actor, object, decision, detail string)

	db       *sql.DB
	postgres bool
	now      func() time.Time
}

// New prepares the requests table in db, which is the audit log's database. When the
// table exists nothing is changed, so the service can run as a role that may only
// SELECT, INSERT and UPDATE there.
func New(ctx context.Context, db *sql.DB, postgres bool, a *authz.Authorizer, record func(action, actor, object, decision, detail string)) (*Service, error) {
	s := &Service{Authz: a, Record: record, db: db, postgres: postgres, now: time.Now}
	id := "id INTEGER PRIMARY KEY AUTOINCREMENT"
	exists := `SELECT count(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'change_requests'`
	if postgres {
		id = "id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY"
		exists = `SELECT to_regclass('change_requests') IS NOT NULL`
	}
	var ready bool
	if err := db.QueryRowContext(ctx, exists).Scan(&ready); err != nil {
		return nil, fmt.Errorf("change requests: %w", err)
	}
	if ready {
		return s, nil
	}
	stmt := `CREATE TABLE IF NOT EXISTS change_requests (` + id + `,
		object TEXT NOT NULL, field TEXT NOT NULL, value TEXT, base TEXT, reason TEXT NOT NULL,
		requester TEXT NOT NULL, assignee TEXT NOT NULL, status TEXT NOT NULL, created TEXT NOT NULL,
		decided_by TEXT NOT NULL DEFAULT '', decided TEXT NOT NULL DEFAULT '', decision_reason TEXT NOT NULL DEFAULT '')`
	if _, err := db.ExecContext(ctx, stmt); err != nil {
		return nil, fmt.Errorf("change requests: the table change_requests does not exist and could not be created (%w); start ostrog once as the role that owns the audit table, then grant the service's role SELECT, INSERT and UPDATE on change_requests", err)
	}
	return s, nil
}

// SetClock replaces the time source, for tests.
func (s *Service) SetClock(now func() time.Time) { s.now = now }

func (s *Service) q(stmt string) string {
	if !s.postgres {
		return stmt
	}
	var b strings.Builder
	n := 0
	for _, c := range stmt {
		if c == '?' {
			n++
			b.WriteString("$" + strconv.Itoa(n))
			continue
		}
		b.WriteRune(c)
	}
	return b.String()
}

func (s *Service) record(action string, p model.Principal, object, decision, detail string) {
	if s.Record != nil {
		s.Record(action, p.Ref(), object, decision, detail)
	}
}

// valueOf returns the field's current value on the object; nil means it has none.
func valueOf(res model.Resource, field string) *string {
	switch {
	case field == tags.FieldDescription:
		if res.Comment != "" {
			return &res.Comment
		}
	case strings.HasPrefix(field, tags.FieldTagPrefix):
		if v, ok := res.Tags[strings.TrimPrefix(field, tags.FieldTagPrefix)]; ok {
			return &v
		}
	}
	return nil
}

func same(a, b *string) bool {
	return (a == nil) == (b == nil) && (a == nil || *a == *b)
}

func (s *Service) ownerOf(name string) string {
	for _, a := range model.Ancestors(name) {
		if o := s.Authz.Grants.Owner(a); o != "" {
			return o
		}
	}
	return ""
}

// File opens a request. The person must be able to see the object; a proposed tag must
// come from the governed dictionary; the proposal must differ from what the object has.
func (s *Service) File(ctx context.Context, p model.Principal, object, field string, value *string, reason string) (Request, error) {
	if p.Kind != model.KindUser || p.OnBehalfOf != nil {
		return Request{}, ErrNotFound
	}
	res, ok := s.Authz.Browse(p, object)
	if !ok {
		return Request{}, ErrNotFound
	}
	reason = strings.TrimSpace(reason)
	if value != nil && *value == "" {
		value = nil
	}
	switch {
	case reason == "" || len(reason) > MaxReason:
		return Request{}, fmt.Errorf("%w: give a reason of at most %d characters", ErrInvalid, MaxReason)
	case field == tags.FieldDescription:
		if value != nil && len(*value) > tags.MaxDescription {
			return Request{}, fmt.Errorf("%w: a description is at most %d characters", ErrInvalid, tags.MaxDescription)
		}
	case strings.HasPrefix(field, tags.FieldTagPrefix):
		key := strings.TrimPrefix(field, tags.FieldTagPrefix)
		probe := map[string]string{key: ""}
		if value != nil {
			probe[key] = *value
		} else if _, known := s.Authz.Objects.TagDictionary()[key]; known {
			probe = nil // removing a tag of the dictionary needs no value
		}
		if err := s.Authz.Objects.ValidateTags(probe); err != nil {
			return Request{}, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
	default:
		return Request{}, fmt.Errorf("%w: a request changes the description or one tag", ErrInvalid)
	}
	base := valueOf(res, field)
	if same(base, value) {
		return Request{}, fmt.Errorf("%w: the object already has this value", ErrInvalid)
	}
	r := Request{Object: object, Field: field, Value: value, Base: base, Reason: reason, Requester: p.Ref(), Assignee: s.ownerOf(object), Status: Open, Created: s.now().UTC()}
	stmt := `INSERT INTO change_requests (object, field, value, base, reason, requester, assignee, status, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	args := []any{r.Object, r.Field, r.Value, r.Base, r.Reason, r.Requester, r.Assignee, r.Status, r.Created.Format(tsLayout)}
	var err error
	if s.postgres {
		err = s.db.QueryRowContext(ctx, s.q(stmt+` RETURNING id`), args...).Scan(&r.ID)
	} else {
		var res sql.Result
		if res, err = s.db.ExecContext(ctx, stmt, args...); err == nil {
			r.ID, err = res.LastInsertId()
		}
	}
	if err != nil {
		return Request{}, fmt.Errorf("change requests: %w", err)
	}
	s.record("request.file", p, object, "allow", "request "+strconv.FormatInt(r.ID, 10)+": "+field)
	return r, nil
}

const columns = `id, object, field, value, base, reason, requester, assignee, status, created, decided_by, decided, decision_reason`

func scan(row interface{ Scan(...any) error }) (Request, error) {
	var r Request
	var value, base sql.NullString
	var created, decided string
	if err := row.Scan(&r.ID, &r.Object, &r.Field, &value, &base, &r.Reason, &r.Requester, &r.Assignee, &r.Status, &created, &r.DecidedBy, &decided, &r.DecisionReason); err != nil {
		return Request{}, err
	}
	if value.Valid {
		r.Value = &value.String
	}
	if base.Valid {
		r.Base = &base.String
	}
	var err error
	if r.Created, err = time.Parse(tsLayout, created); err != nil {
		return Request{}, fmt.Errorf("change requests: stored time of request %d: %w", r.ID, err)
	}
	if decided != "" {
		t, err := time.Parse(tsLayout, decided)
		if err != nil {
			return Request{}, fmt.Errorf("change requests: stored time of request %d: %w", r.ID, err)
		}
		r.Decided = &t
	}
	return r, nil
}

// List returns the requests on an object the person may see, newest first, each with
// the field's current value.
func (s *Service) List(ctx context.Context, p model.Principal, object string) ([]Request, error) {
	res, ok := s.Authz.Browse(p, object)
	if !ok {
		return nil, ErrNotFound
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+columns+` FROM change_requests WHERE object = ? ORDER BY id DESC LIMIT `+strconv.Itoa(MaxListed)), object)
	if err != nil {
		return nil, fmt.Errorf("change requests: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Request{}
	for rows.Next() {
		r, err := scan(rows)
		if err != nil {
			return nil, err
		}
		r.Current = valueOf(res, r.Field)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Service) get(ctx context.Context, id int64) (Request, error) {
	r, err := scan(s.db.QueryRowContext(ctx, s.q(`SELECT `+columns+` FROM change_requests WHERE id = ?`), id))
	if errors.Is(err, sql.ErrNoRows) {
		return Request{}, ErrNotFound
	}
	return r, err
}

// close marks an open request as decided. It fails with ErrClosed when someone else
// closed it first.
func (s *Service) close(ctx context.Context, r *Request, status string, by model.Principal, reason string) error {
	now := s.now().UTC()
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE change_requests SET status = ?, decided_by = ?, decided = ?, decision_reason = ? WHERE id = ? AND status = ?`),
		status, by.Ref(), now.Format(tsLayout), reason, r.ID, Open)
	if err != nil {
		return fmt.Errorf("change requests: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrClosed
	}
	r.Status, r.DecidedBy, r.Decided, r.DecisionReason = status, by.Ref(), &now, reason
	return nil
}

// open loads a request the person may see and checks that it is still open.
func (s *Service) open(ctx context.Context, p model.Principal, id int64) (Request, model.Resource, error) {
	r, err := s.get(ctx, id)
	if err != nil {
		return Request{}, model.Resource{}, err
	}
	res, ok := s.Authz.Browse(p, r.Object)
	if !ok {
		return Request{}, model.Resource{}, ErrNotFound
	}
	r.Current = valueOf(res, r.Field)
	if r.Status != Open {
		return r, res, ErrClosed
	}
	return r, res, nil
}

// decider checks that p may decide the request: a person who holds MODIFY on the object
// (its owner does), and not the one who asked.
func (s *Service) decider(p model.Principal, r Request, action string) error {
	if p.Kind != model.KindUser || p.OnBehalfOf != nil || !s.Authz.Grants.Has(p, grants.Modify, r.Object) {
		s.record(action+"_refused", p, r.Object, "deny", "request "+strconv.FormatInt(r.ID, 10)+": no MODIFY on the object")
		return ErrForbidden
	}
	if p.Ref() == r.Requester {
		s.record(action+"_refused", p, r.Object, "deny", "request "+strconv.FormatInt(r.ID, 10)+": own request")
		return ErrOwn
	}
	return nil
}

// Approve applies the requested change as p and closes the request. It is refused when
// the field no longer has the value it had when the request was filed; the request
// returned then shows the current and the proposed value.
func (s *Service) Approve(ctx context.Context, p model.Principal, id int64) (Request, error) {
	r, res, err := s.open(ctx, p, id)
	if err != nil {
		return r, err
	}
	if err := s.decider(p, r, "request.approve"); err != nil {
		return r, err
	}
	if !same(r.Current, r.Base) {
		return r, ErrStale
	}
	var comment *string
	var newTags map[string]string
	if r.Field == tags.FieldDescription {
		empty := ""
		comment = &empty
		if r.Value != nil {
			comment = r.Value
		}
	} else {
		key := strings.TrimPrefix(r.Field, tags.FieldTagPrefix)
		newTags = map[string]string{}
		for k, v := range res.Tags {
			newTags[k] = v
		}
		delete(newTags, key)
		if r.Value != nil {
			newTags[key] = *r.Value
		}
	}
	// Claim the request first, so that two approvers cannot both apply it.
	if err := s.close(ctx, &r, Approved, p, ""); err != nil {
		return r, err
	}
	if _, err := s.Authz.Objects.EditFor(p, r.Requester, r.Object, comment, newTags); err != nil {
		// The change did not happen: put the request back so that it can be decided again.
		if _, uerr := s.db.ExecContext(ctx, s.q(`UPDATE change_requests SET status = ?, decided_by = '', decided = '', decision_reason = '' WHERE id = ?`), Open, r.ID); uerr != nil {
			return r, fmt.Errorf("change requests: the change failed (%w) and the request could not be reopened: %w", err, uerr)
		}
		r.Status, r.DecidedBy, r.Decided = Open, "", nil
		return r, err
	}
	r.Current = r.Value
	s.record("request.approve", p, r.Object, "allow", "request "+strconv.FormatInt(r.ID, 10)+" of "+r.Requester)
	return r, nil
}

// Reject closes the request without changing the object. The reason is shown to the requester.
func (s *Service) Reject(ctx context.Context, p model.Principal, id int64, reason string) (Request, error) {
	r, _, err := s.open(ctx, p, id)
	if err != nil {
		return r, err
	}
	if err := s.decider(p, r, "request.reject"); err != nil {
		return r, err
	}
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > MaxReason {
		return r, fmt.Errorf("%w: give a reason of at most %d characters", ErrInvalid, MaxReason)
	}
	if err := s.close(ctx, &r, Rejected, p, reason); err != nil {
		return r, err
	}
	s.record("request.reject", p, r.Object, "allow", "request "+strconv.FormatInt(r.ID, 10)+" of "+r.Requester)
	return r, nil
}

// Withdraw closes the person's own request.
func (s *Service) Withdraw(ctx context.Context, p model.Principal, id int64) (Request, error) {
	r, _, err := s.open(ctx, p, id)
	if err != nil {
		return r, err
	}
	if p.Ref() != r.Requester {
		s.record("request.withdraw_refused", p, r.Object, "deny", "request "+strconv.FormatInt(r.ID, 10)+": not the requester")
		return r, ErrForbidden
	}
	if err := s.close(ctx, &r, Withdrawn, p, ""); err != nil {
		return r, err
	}
	s.record("request.withdraw", p, r.Object, "allow", "request "+strconv.FormatInt(r.ID, 10))
	return r, nil
}
