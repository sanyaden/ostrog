// Package versions keeps every accepted change to an object's metadata as a numbered
// version, in the same database as the audit log. The versions are both the object's
// history and what a process restores its objects from at start.
//
// Versions are only ever added. Nothing here changes or removes one.
package versions

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Fields a change can name. A tag is FieldTagPrefix followed by its key.
const (
	FieldDescription = "description"
	FieldClass       = "data_class"
	FieldTagPrefix   = "tag:"
)

// Change is one field of one version. Old is nil when the field was added, New is nil
// when it was removed.
type Change struct {
	Field string  `json:"field"`
	Old   *string `json:"old,omitempty"`
	New   *string `json:"new,omitempty"`
}

// Version is one accepted change to an object.
type Version struct {
	ID        int64     `json:"-"`
	Object    string    `json:"object"`
	Major     int       `json:"major"`
	Minor     int       `json:"minor"`
	Time      time.Time `json:"time"`
	Actor     string    `json:"actor"`
	RequestID string    `json:"request_id,omitempty"`
	// Requester is who asked for the change, when it was applied on someone's request.
	Requester string   `json:"requester,omitempty"`
	Changes   []Change `json:"changes"`
}

// Number is the version's number as people read it, for example "2.1".
func (v Version) Number() string { return strconv.Itoa(v.Major) + "." + strconv.Itoa(v.Minor) }

// Store reads and adds versions. It is safe for concurrent use, and by several processes.
type Store struct {
	db       *sql.DB
	postgres bool
	now      func() time.Time
}

// ErrBusy means another change to the same object was stored at the same moment.
var ErrBusy = errors.New("the object was changed at the same moment; try again")

const tsLayout = "2006-01-02T15:04:05.000000000Z"

// Open prepares the store in db, which is the audit log's database.
func Open(ctx context.Context, db *sql.DB, postgres bool) (*Store, error) {
	s := &Store{db: db, postgres: postgres, now: time.Now}
	id := "id INTEGER PRIMARY KEY AUTOINCREMENT"
	exists := `SELECT count(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'object_versions'`
	column := `SELECT count(*) > 0 FROM pragma_table_info('object_versions') WHERE name = 'requester'`
	if postgres {
		id = "id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY"
		exists = `SELECT to_regclass('object_versions') IS NOT NULL`
		column = `SELECT count(*) > 0 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'object_versions' AND column_name = 'requester'`
	}
	const hint = "start ostrog once as the role that owns the audit table, then grant the service's role SELECT and INSERT on object_versions"
	var ready, hasRequester bool
	if err := db.QueryRowContext(ctx, exists).Scan(&ready); err != nil {
		return nil, fmt.Errorf("versions: %w", err)
	}
	if !ready {
		stmt := `CREATE TABLE IF NOT EXISTS object_versions (` + id + `,
			object TEXT NOT NULL, major INTEGER NOT NULL, minor INTEGER NOT NULL, at TEXT NOT NULL,
			actor TEXT NOT NULL, request_id TEXT NOT NULL, changes TEXT NOT NULL, requester TEXT NOT NULL DEFAULT '',
			UNIQUE (object, major, minor))`
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return nil, fmt.Errorf("versions: the table object_versions does not exist and could not be created (%w); %s", err, hint)
		}
		return s, nil
	}
	// A table from before versions recorded the requester gets the column. When it is
	// there already nothing is changed, so the service can run as a role that may only
	// SELECT and INSERT.
	if err := db.QueryRowContext(ctx, column).Scan(&hasRequester); err != nil {
		return nil, fmt.Errorf("versions: %w", err)
	}
	if !hasRequester {
		if _, err := db.ExecContext(ctx, `ALTER TABLE object_versions ADD COLUMN requester TEXT NOT NULL DEFAULT ''`); err != nil {
			return nil, fmt.Errorf("versions: the table object_versions could not be brought up to date (%w); %s", err, hint)
		}
	}
	return s, nil
}

// SetClock replaces the time source, for tests.
func (s *Store) SetClock(now func() time.Time) { s.now = now }

func (s *Store) q(stmt string) string {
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

// Major reports whether a set of changes advances the major number: a change of data
// class does, anything else advances the minor number.
func Major(changes []Change) bool {
	for _, c := range changes {
		if c.Field == FieldClass {
			return true
		}
	}
	return false
}

// Append stores a new version of the object. The object's starting state counts as
// version 1.0, so the first change is 1.1 or 2.0. Changes must not be empty.
func (s *Store) Append(ctx context.Context, object, actor, requestID string, changes []Change) (Version, error) {
	return s.AppendFor(ctx, object, actor, "", requestID, changes)
}

// AppendFor is Append for a change applied on the request of requester.
func (s *Store) AppendFor(ctx context.Context, object, actor, requester, requestID string, changes []Change) (Version, error) {
	if len(changes) == 0 {
		return Version{}, errors.New("versions: a version needs at least one change")
	}
	raw, err := json.Marshal(changes)
	if err != nil {
		return Version{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Version{}, err
	}
	defer func() { _ = tx.Rollback() }()
	v := Version{Object: object, Major: 1, Actor: actor, Requester: requester, RequestID: requestID, Changes: changes, Time: s.now().UTC()}
	err = tx.QueryRowContext(ctx, s.q(`SELECT major, minor FROM object_versions WHERE object = ? ORDER BY id DESC LIMIT 1`), object).Scan(&v.Major, &v.Minor)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Version{}, err
	}
	if Major(changes) {
		v.Major, v.Minor = v.Major+1, 0
	} else {
		v.Minor++
	}
	if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO object_versions (object, major, minor, at, actor, request_id, changes, requester) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`),
		object, v.Major, v.Minor, v.Time.Format(tsLayout), actor, requestID, string(raw), requester); err != nil {
		// The only constraint is the version number: two processes took the same one.
		return Version{}, fmt.Errorf("%w (%w)", ErrBusy, err)
	}
	if err := tx.Commit(); err != nil {
		return Version{}, err
	}
	return v, nil
}

func (s *Store) query(ctx context.Context, where string, args ...any) ([]Version, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT id, object, major, minor, at, actor, request_id, changes, requester FROM object_versions `+where+` ORDER BY id`), args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Version{}
	for rows.Next() {
		var v Version
		var at, raw string
		if err := rows.Scan(&v.ID, &v.Object, &v.Major, &v.Minor, &at, &v.Actor, &v.RequestID, &raw, &v.Requester); err != nil {
			return nil, err
		}
		if v.Time, err = time.Parse(tsLayout, at); err != nil {
			return nil, fmt.Errorf("versions: stored time of %s %s: %w", v.Object, v.Number(), err)
		}
		if err := json.Unmarshal([]byte(raw), &v.Changes); err != nil {
			return nil, fmt.Errorf("versions: stored changes of %s %s: %w", v.Object, v.Number(), err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// List returns the object's versions, oldest first.
func (s *Store) List(ctx context.Context, object string) ([]Version, error) {
	return s.query(ctx, `WHERE object = ?`, object)
}

// After returns every version stored after the one with the given id, oldest first.
// After(ctx, 0) returns all of them.
func (s *Store) After(ctx context.Context, id int64) ([]Version, error) {
	return s.query(ctx, `WHERE id > ?`, id)
}

// Latest returns the last n versions of all objects, the newest first.
func (s *Store) Latest(ctx context.Context, n int) ([]Version, error) {
	out, err := s.query(ctx, `WHERE id > (SELECT coalesce(max(id), 0) FROM object_versions) - ?`, n)
	if err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// Compare lists every field that differs between two versions of one object, once, with
// its value at the earlier and at the later version. versions is the object's full list,
// oldest first; from and to are numbers such as "1.2", and "1.0" is the starting state.
func Compare(versions []Version, from, to string) ([]Change, error) {
	index := func(number string) (int, error) {
		if number == "1.0" {
			return -1, nil
		}
		for i, v := range versions {
			if v.Number() == number {
				return i, nil
			}
		}
		return 0, fmt.Errorf("there is no version %s", number)
	}
	a, err := index(from)
	if err != nil {
		return nil, err
	}
	b, err := index(to)
	if err != nil {
		return nil, err
	}
	if a > b {
		a, b = b, a
	}
	var order []string
	first, last := map[string]*string{}, map[string]*string{}
	for _, v := range versions[a+1 : b+1] {
		for _, c := range v.Changes {
			if _, seen := first[c.Field]; !seen {
				first[c.Field] = c.Old
				order = append(order, c.Field)
			}
			last[c.Field] = c.New
		}
	}
	out := []Change{}
	for _, f := range order {
		o, n := first[f], last[f]
		if (o == nil) != (n == nil) || (o != nil && *o != *n) {
			out = append(out, Change{Field: f, Old: o, New: n})
		}
	}
	return out, nil
}
