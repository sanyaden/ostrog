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
	"github.com/sanyaden/ostrog/internal/changerules"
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
	Field  string `json:"field"` // "description", "tag:<key>", "column:<name>", "data_class" or "file_delete"
	// Value is the proposed value; nil proposes to remove the field's value.
	Value *string `json:"value,omitempty"`
	// Base is the field's value when the request was filed. An approval is refused
	// when the field no longer has it.
	Base      *string `json:"base,omitempty"`
	Reason    string  `json:"reason"`
	Requester string  `json:"requester"`
	// Assignee is who the request waits for: the object's owner, or the security group,
	// as a typed reference.
	Assignee string `json:"assignee,omitempty"`
	// Approver is the role that decides: "owner" (a holder of MODIFY) or "security".
	Approver string `json:"approver"`
	// SelfApproval says that the requester may decide the request when they hold the role.
	SelfApproval bool `json:"self_approval,omitempty"`
	// Rule names the change rule that made the change wait; empty for a request filed
	// by a person who may not change the object.
	Rule    string    `json:"rule,omitempty"`
	Status  string    `json:"status"`
	Created time.Time `json:"created"`
	// DecidedBy, Decided and DecisionReason are set once the request is closed.
	DecidedBy      string     `json:"decided_by,omitempty"`
	Decided        *time.Time `json:"decided,omitempty"`
	DecisionReason string     `json:"decision_reason,omitempty"`
	// Current is the field's value now. It is filled in when a request is shown.
	Current *string `json:"current,omitempty"`
	// MayDecide and MayWithdraw say what the person the request is shown to may do.
	MayDecide   bool `json:"may_decide,omitempty"`
	MayWithdraw bool `json:"may_withdraw,omitempty"`
}

// Errors a caller can tell apart.
var (
	ErrNotFound  = errors.New("there is no such request, or you may not see it")
	ErrForbidden = errors.New("you may not decide this request")
	ErrOwn       = errors.New("a request is decided by someone other than its requester")
	ErrClosed    = errors.New("the request is already closed")
	ErrStale     = errors.New("the field was changed after the request was filed")
	ErrInvalid   = errors.New("invalid request")
	ErrRefused   = errors.New("the change rules refuse this change")
	// ErrPassedOn is not a failure: the owner agreed, and the request now waits for security.
	ErrPassedOn = errors.New("the request now waits for security")
)

const tsLayout = "2006-01-02T15:04:05.000000000Z"

// Service files and decides requests.
type Service struct {
	Authz *authz.Authorizer
	// Rules decides whether a permitted change applies at once, waits or is refused.
	// Without it the built-in rules apply.
	Rules *changerules.Store
	// Record writes an audit record.
	Record func(action, actor, object, decision, detail string)

	// Files deletes uploaded files. Without it no deletion can be asked for here.
	Files Files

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
		return s, s.upgrade(ctx)
	}
	stmt := `CREATE TABLE IF NOT EXISTS change_requests (` + id + `,
		object TEXT NOT NULL, field TEXT NOT NULL, value TEXT, base TEXT, reason TEXT NOT NULL,
		requester TEXT NOT NULL, assignee TEXT NOT NULL, status TEXT NOT NULL, created TEXT NOT NULL,
		decided_by TEXT NOT NULL DEFAULT '', decided TEXT NOT NULL DEFAULT '', decision_reason TEXT NOT NULL DEFAULT '',
		approver TEXT NOT NULL DEFAULT 'owner', self_approval INTEGER NOT NULL DEFAULT 0, rule TEXT NOT NULL DEFAULT '')`
	if _, err := db.ExecContext(ctx, stmt); err != nil {
		return nil, fmt.Errorf("change requests: the table change_requests does not exist and could not be created (%w); start ostrog once as the role that owns the audit table, then grant the service's role SELECT, INSERT and UPDATE on change_requests", err)
	}
	return s, nil
}

// upgrade adds the columns a table made by an earlier version lacks.
func (s *Service) upgrade(ctx context.Context) error {
	has := `SELECT count(*) > 0 FROM pragma_table_info('change_requests') WHERE name = 'approver'`
	if s.postgres {
		has = `SELECT count(*) > 0 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'change_requests' AND column_name = 'approver'`
	}
	var ok bool
	if err := s.db.QueryRowContext(ctx, has).Scan(&ok); err != nil {
		return fmt.Errorf("change requests: %w", err)
	}
	if ok {
		return nil
	}
	for _, col := range []string{`approver TEXT NOT NULL DEFAULT 'owner'`, `self_approval INTEGER NOT NULL DEFAULT 0`, `rule TEXT NOT NULL DEFAULT ''`} {
		if _, err := s.db.ExecContext(ctx, `ALTER TABLE change_requests ADD COLUMN `+col); err != nil {
			return fmt.Errorf("change requests: the table change_requests lacks columns of this version and could not be updated (%w); start ostrog once as the role that owns it", err)
		}
	}
	return nil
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
	case field == tags.FieldClass:
		return &res.DataClass
	case strings.HasPrefix(field, tags.FieldColumnPrefix):
		for _, c := range res.Columns {
			if c.Name == strings.TrimPrefix(field, tags.FieldColumnPrefix) && c.Comment != "" {
				return &c.Comment
			}
		}
	case strings.HasPrefix(field, tags.FieldTagPrefix):
		if v, ok := res.Tags[strings.TrimPrefix(field, tags.FieldTagPrefix)]; ok {
			return &v
		}
	}
	return nil
}

func hasColumn(res model.Resource, column string) bool {
	for _, c := range res.Columns {
		if c.Name == column {
			return true
		}
	}
	return false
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
	case strings.HasPrefix(field, tags.FieldColumnPrefix):
		if !hasColumn(res, strings.TrimPrefix(field, tags.FieldColumnPrefix)) {
			return Request{}, fmt.Errorf("%w: %w", ErrInvalid, tags.ErrNoColumn)
		}
		if value != nil && len(*value) > tags.MaxDescription {
			return Request{}, fmt.Errorf("%w: a description is at most %d characters", ErrInvalid, tags.MaxDescription)
		}
	default:
		return Request{}, fmt.Errorf("%w: a request changes the description, a column's description or one tag", ErrInvalid)
	}
	base := valueOf(res, field)
	if same(base, value) {
		return Request{}, fmt.Errorf("%w: the object already has this value", ErrInvalid)
	}
	r := Request{Object: object, Field: field, Value: value, Base: base, Reason: reason, Requester: p.Ref(), Assignee: s.ownerOf(object), Approver: changerules.ApproverOwner}
	if err := s.insert(ctx, &r); err != nil {
		return Request{}, err
	}
	s.record("request.file", p, object, "allow", "request "+strconv.FormatInt(r.ID, 10)+": "+field)
	r.MayWithdraw = true
	return r, nil
}

// insert stores a new open request and sets its id.
func (s *Service) insert(ctx context.Context, r *Request) error {
	r.Status, r.Created = Open, s.now().UTC()
	self := 0
	if r.SelfApproval {
		self = 1
	}
	stmt := `INSERT INTO change_requests (object, field, value, base, reason, requester, assignee, status, created, approver, self_approval, rule) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	args := []any{r.Object, r.Field, r.Value, r.Base, r.Reason, r.Requester, r.Assignee, r.Status, r.Created.Format(tsLayout), r.Approver, self, r.Rule}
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
		return fmt.Errorf("change requests: %w", err)
	}
	return nil
}

const columns = `id, object, field, value, base, reason, requester, assignee, status, created, decided_by, decided, decision_reason, approver, self_approval, rule`

func scan(row interface{ Scan(...any) error }) (Request, error) {
	var r Request
	var value, base sql.NullString
	var created, decided string
	var self int
	if err := row.Scan(&r.ID, &r.Object, &r.Field, &value, &base, &r.Reason, &r.Requester, &r.Assignee, &r.Status, &created, &r.DecidedBy, &decided, &r.DecisionReason, &r.Approver, &self, &r.Rule); err != nil {
		return Request{}, err
	}
	r.SelfApproval = self != 0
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
		if r.Status == Open {
			r.MayDecide = s.mayDecide(p, r) == ""
			r.MayWithdraw = p.Ref() == r.Requester
		}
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
		// Security decides the requests sent to it without holding a grant on the object.
		if r.Approver != changerules.ApproverSecurity || !s.reviewer(p) {
			return Request{}, model.Resource{}, ErrNotFound
		}
		if res, ok = s.Authz.Objects.Get(r.Object); !ok {
			return Request{}, model.Resource{}, ErrNotFound
		}
	}
	r.Current = valueOf(res, r.Field)
	if r.Status != Open {
		return r, res, ErrClosed
	}
	return r, res, nil
}

// reviewer reports whether p is a person in the security group.
func (s *Service) reviewer(p model.Principal) bool {
	return p.Kind == model.KindUser && p.OnBehalfOf == nil && p.InGroup(s.Authz.Objects.SecurityGroup())
}

// Queue returns the open requests that wait for security, oldest first, each with the
// field's current value. Only a person in the security group gets it.
func (s *Service) Queue(ctx context.Context, p model.Principal) ([]Request, error) {
	if !s.reviewer(p) {
		return nil, ErrForbidden
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+columns+` FROM change_requests WHERE status = ? AND approver = ? ORDER BY id LIMIT `+strconv.Itoa(MaxListed)), Open, changerules.ApproverSecurity)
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
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if res, ok := s.Authz.Objects.Get(out[i].Object); ok {
			out[i].Current = valueOf(res, out[i].Field)
		}
		out[i].MayDecide = s.mayDecide(p, out[i]) == ""
		out[i].MayWithdraw = p.Ref() == out[i].Requester
	}
	return out, nil
}

// Waiting returns the open requests p may decide or has made, oldest first, on objects p
// may see.
func (s *Service) Waiting(ctx context.Context, p model.Principal) ([]Request, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+columns+` FROM change_requests WHERE status = ? ORDER BY id`), Open)
	if err != nil {
		return nil, fmt.Errorf("change requests: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Request{}
	for rows.Next() && len(out) < MaxListed {
		r, err := scan(rows)
		if err != nil {
			return nil, err
		}
		r.MayDecide, r.MayWithdraw = s.mayDecide(p, r) == "", p.Ref() == r.Requester
		res, ok := s.Authz.Browse(p, r.Object)
		if ok && (r.MayDecide || r.MayWithdraw) {
			r.Current = valueOf(res, r.Field)
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

// mayDecide says why p may not decide the request, or "" when p may: a person in the
// request's approver role, and not the one who asked unless the rule allowed that.
func (s *Service) mayDecide(p model.Principal, r Request) string {
	if p.Kind != model.KindUser || p.OnBehalfOf != nil {
		return "not a person"
	}
	if r.Approver == changerules.ApproverSecurity {
		if !p.InGroup(s.Authz.Objects.SecurityGroup()) {
			return "not in the security group"
		}
	} else if !s.Authz.Grants.Has(p, grants.Modify, r.Object) {
		return "no MODIFY on the object"
	}
	if p.Ref() == r.Requester && !r.SelfApproval {
		return "own request"
	}
	return ""
}

func (s *Service) decider(p model.Principal, r Request, action string) error {
	why := s.mayDecide(p, r)
	if why == "" {
		return nil
	}
	s.record(action+"_refused", p, r.Object, "deny", "request "+strconv.FormatInt(r.ID, 10)+": "+why)
	if why == "own request" {
		return ErrOwn
	}
	return ErrForbidden
}

func (s *Service) rules() *changerules.Store {
	if s.Rules == nil {
		s.Rules = changerules.NewStore(s.Authz.Objects.Classes())
	}
	return s.Rules
}

// actionOf names the kind of change a request's field stands for.
func actionOf(field string) string {
	switch field {
	case tags.FieldDescription:
		return changerules.ActionDescription
	case tags.FieldClass:
		return changerules.ActionClassRaise
	}
	if strings.HasPrefix(field, tags.FieldColumnPrefix) {
		return changerules.ActionDescription
	}
	return changerules.ActionTag
}

// Decide answers what the rules in force say about one kind of change to res by p. A
// change that only security decides (a class, a governed tag) is made alone and at once
// by a person in the security group; from anyone else it waits for security, and nobody
// approves their own.
func (s *Service) Decide(p model.Principal, res model.Resource, action string) changerules.Decision {
	d := s.rules().For(p, s.ownerOf(res.Name) == p.Ref(), res, action)
	if changerules.Floored(action) && d.Outcome == changerules.Wait {
		if s.reviewer(p) {
			return changerules.Decision{Outcome: changerules.Apply, Rule: d.Rule}
		}
		d.Approver, d.SelfApproval = changerules.ApproverSecurity, false
	}
	return d
}

func (s *Service) assignee(object, approver string) string {
	if approver == changerules.ApproverSecurity {
		return "group:" + s.Authz.Objects.SecurityGroup()
	}
	return s.ownerOf(object)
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
	note := "request " + strconv.FormatInt(r.ID, 10)
	if r.Approver == changerules.ApproverOwner {
		// An approval by the owner role is that person's change: the rules that would
		// refuse it, or send it to security, do the same to the request.
		action := actionOf(r.Field)
		if r.Field == tags.FieldClass && r.Value != nil && !s.Authz.Objects.Raises(r.Object, *r.Value) {
			action = changerules.ActionClassLower
		}
		switch d := s.Decide(p, res, action); {
		case d.Outcome == changerules.Refuse:
			s.record("request.approve_refused", p, r.Object, "deny", note+": rule "+d.Rule)
			return r, fmt.Errorf("%w (rule %s)", ErrRefused, d.Rule)
		case d.Outcome == changerules.Wait && d.Approver == changerules.ApproverSecurity:
			to := s.assignee(r.Object, d.Approver)
			if _, err := s.db.ExecContext(ctx, s.q(`UPDATE change_requests SET approver = ?, assignee = ?, rule = ? WHERE id = ? AND status = ?`), d.Approver, to, d.Rule, r.ID, Open); err != nil {
				return r, fmt.Errorf("change requests: %w", err)
			}
			r.Approver, r.Assignee, r.Rule = d.Approver, to, d.Rule
			s.record("request.pass_on", p, r.Object, "allow", note+" to security: rule "+d.Rule)
			return r, ErrPassedOn
		default:
			note += ", rule " + d.Rule
		}
	}
	var comment *string
	var newTags map[string]string
	switch r.Field {
	case FieldDelete:
		if s.Files == nil || !s.Files.Stored(ctx, r.Object) {
			return r, ErrStale // the file is gone already
		}
	case tags.FieldClass:
		if r.Value == nil {
			return r, ErrStale
		}
	case tags.FieldDescription:
		empty := ""
		comment = &empty
		if r.Value != nil {
			comment = r.Value
		}
	default:
		if strings.HasPrefix(r.Field, tags.FieldColumnPrefix) {
			break
		}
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
	switch {
	case r.Field == FieldDelete:
		_, err = s.Files.DeleteApproved(ctx, p, r.Requester, note, r.Object)
	case r.Field == tags.FieldClass:
		_, err = s.Authz.Objects.SetClassNoted(p, r.Requester, note, r.Object, *r.Value)
	case strings.HasPrefix(r.Field, tags.FieldColumnPrefix):
		text := ""
		if r.Value != nil {
			text = *r.Value
		}
		_, err = s.Authz.Objects.DescribeColumn(p, r.Requester, note, r.Object, strings.TrimPrefix(r.Field, tags.FieldColumnPrefix), text)
	default:
		_, err = s.Authz.Objects.EditNoted(p, r.Requester, note, r.Object, comment, newTags)
	}
	if err != nil {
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
