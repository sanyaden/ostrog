// Package storozhovyi reads the audit log, and only reads it, and turns one week of it
// into a report: who reaches which objects by which way, where requests are refused,
// and what changed since the week before.
//
// It is the first stage of the watchman ("сторожовий"): it needs nothing from the
// running service, changes nothing in it, and works on the records the service writes
// today. It never reads a record's details, policies or request id, so query texts,
// paths and reasons stay in the log.
package storozhovyi

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // PostgreSQL driver, registered as "pgx"
	_ "modernc.org/sqlite"             // pure-Go SQLite driver
)

// Event is the part of one audit record the report uses.
type Event struct {
	Seq        int64
	Time       time.Time
	Actor      string
	OnBehalfOf string
	Action     string
	Object     string
	Decision   string
}

// Source yields the events of a period in the order they were written.
type Source interface {
	Events(ctx context.Context, from, to time.Time, fn func(Event) error) error
}

// tsLayout is the fixed-width layout the audit log stores times in; such times sort
// as text exactly as they sort in time.
const tsLayout = "2006-01-02T15:04:05.000000000Z"

// pageSize is how many records one query returns. The log is read page by page, by
// record number, so a week of any size is never held in memory at once.
const pageSize = 5000

// Reader reads the audit table of a SQLite file or a PostgreSQL database. It issues
// SELECT statements only: the SQLite file is opened read-only, and in PostgreSQL every
// query runs in a READ ONLY transaction, which the server enforces.
type Reader struct {
	db       *sql.DB
	postgres bool
	page     int
}

// OpenSQLite opens the audit database file read-only. The file must exist: the reader
// never creates one.
func OpenSQLite(path string) (*Reader, error) {
	if path == "" {
		return nil, errors.New("storozhovyi: the audit database path is required")
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("storozhovyi: %w", err)
	}
	if st.IsDir() {
		return nil, fmt.Errorf("storozhovyi: %s is a directory", path)
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)")
	if err != nil {
		return nil, fmt.Errorf("storozhovyi: %w", err)
	}
	db.SetMaxOpenConns(1)
	return &Reader{db: db, page: pageSize}, nil
}

// OpenPostgres connects to the database that holds the audit log. Give it a role that
// may only SELECT from the audit table.
func OpenPostgres(dsn string) (*Reader, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("storozhovyi: the PostgreSQL connection string is required")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		// The driver's error can repeat the connection string; never pass a password on.
		return nil, errors.New("storozhovyi: the PostgreSQL connection string is not valid")
	}
	db.SetMaxOpenConns(2)
	return &Reader{db: db, postgres: true, page: pageSize}, nil
}

// Close closes the connection.
func (r *Reader) Close() error { return r.db.Close() }

// Events calls fn for every record with from <= time < to, in the order written.
func (r *Reader) Events(ctx context.Context, from, to time.Time, fn func(Event) error) error {
	stmt := `SELECT seq, ts, actor, on_behalf_of, action, object, decision FROM audit
		WHERE ts >= ? AND ts < ? AND seq > ? ORDER BY seq LIMIT ?`
	if r.postgres {
		stmt = `SELECT seq, ts, actor, on_behalf_of, action, object, decision FROM audit
		WHERE ts >= $1 AND ts < $2 AND seq > $3 ORDER BY seq LIMIT $4`
	}
	lo, hi := from.UTC().Format(tsLayout), to.UTC().Format(tsLayout)
	var after int64
	for {
		n, last, err := r.pageOf(ctx, stmt, lo, hi, after, fn)
		if err != nil {
			return err
		}
		if n < r.page {
			return nil
		}
		after = last
	}
}

func (r *Reader) pageOf(ctx context.Context, stmt, lo, hi string, after int64, fn func(Event) error) (n int, last int64, err error) {
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: r.postgres})
	if err != nil {
		return 0, 0, r.clean(err)
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, stmt, lo, hi, after, r.page)
	if err != nil {
		return 0, 0, r.clean(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var e Event
		var ts string
		if err := rows.Scan(&e.Seq, &ts, &e.Actor, &e.OnBehalfOf, &e.Action, &e.Object, &e.Decision); err != nil {
			return n, last, r.clean(err)
		}
		if e.Time, err = time.Parse(tsLayout, ts); err != nil {
			return n, last, fmt.Errorf("storozhovyi: record %d: %w", e.Seq, err)
		}
		n, last = n+1, e.Seq
		if err := fn(e); err != nil {
			return n, last, err
		}
	}
	return n, last, r.clean(rows.Err())
}

// clean keeps connection details out of errors that reach a terminal or a log.
func (r *Reader) clean(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if r.postgres {
		return errors.New("storozhovyi: reading the audit log from PostgreSQL failed (check the connection string, and that the role may SELECT from the audit table)")
	}
	return fmt.Errorf("storozhovyi: reading the audit log failed: %w", err)
}
