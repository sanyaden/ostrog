// Package audit is the append-only, hash-chained audit log (spec: audit-log).
package audit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

// Record is one audit entry.
type Record struct {
	Seq        int64           `json:"seq"`
	Time       time.Time       `json:"time"`
	Actor      string          `json:"actor"`
	OnBehalfOf string          `json:"on_behalf_of,omitempty"`
	Action     string          `json:"action"`
	Object     string          `json:"object,omitempty"`
	Decision   string          `json:"decision,omitempty"`
	Policies   []string        `json:"policies,omitempty"`
	RequestID  string          `json:"request_id,omitempty"`
	Details    json.RawMessage `json:"details,omitempty"`
	PrevHash   string          `json:"prev_hash"`
	Hash       string          `json:"hash"`
}

// Filter selects records. Zero fields match anything.
type Filter struct {
	Actor, OnBehalfOf, Object, Action, Decision string
	From, To                                    time.Time
	Limit                                       int
}

// Log is an append-only audit log stored in SQLite.
type Log struct {
	db  *sql.DB
	mu  sync.Mutex
	now func() time.Time
}

const schema = `
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  on_behalf_of TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  object TEXT NOT NULL DEFAULT '',
  decision TEXT NOT NULL DEFAULT '',
  policies TEXT NOT NULL DEFAULT '',
  request_id TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '',
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_actor_ts ON audit(actor, ts);
CREATE INDEX IF NOT EXISTS audit_obo_ts ON audit(on_behalf_of, ts);
CREATE INDEX IF NOT EXISTS audit_object_ts ON audit(object, ts);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
`

// Open opens or creates the log at dsn (a file path, or ":memory:").
func Open(dsn string) (*Log, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("audit schema: %w", err)
	}
	return &Log{db: db, now: time.Now}, nil
}

// Close closes the log.
func (l *Log) Close() error { return l.db.Close() }

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

func hashOf(r Record) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s",
		r.PrevHash, r.Time.UTC().Format(time.RFC3339Nano), r.Actor, r.OnBehalfOf, r.Action, r.Object,
		r.Decision, strings.Join(r.Policies, ","), r.RequestID, string(r.Details))
	return hex.EncodeToString(h.Sum(nil))
}

// Append adds a record, chaining it to the previous one. Seq, Time, PrevHash and Hash are set by the log.
func (l *Log) Append(ctx context.Context, r Record) (Record, error) {
	if r.Actor == "" || r.Action == "" {
		return Record{}, errors.New("audit record needs actor and action")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return Record{}, err
	}
	defer tx.Rollback()
	prev := genesis
	if err := tx.QueryRowContext(ctx, `SELECT hash FROM audit ORDER BY seq DESC LIMIT 1`).Scan(&prev); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Record{}, err
	}
	r.Time = l.now().UTC()
	r.PrevHash = prev
	if len(r.Details) == 0 {
		r.Details = nil
	}
	r.Hash = hashOf(r)
	res, err := tx.ExecContext(ctx, `INSERT INTO audit(ts, actor, on_behalf_of, action, object, decision, policies, request_id, details, prev_hash, hash)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		r.Time.Format(time.RFC3339Nano), r.Actor, r.OnBehalfOf, r.Action, r.Object, r.Decision,
		strings.Join(r.Policies, ","), r.RequestID, string(r.Details), r.PrevHash, r.Hash)
	if err != nil {
		return Record{}, err
	}
	if r.Seq, err = res.LastInsertId(); err != nil {
		return Record{}, err
	}
	return r, tx.Commit()
}

// Must appends and ignores the result; it is for best-effort event hooks.
// Errors are returned so callers that care can check them.
func (l *Log) Must(r Record) error {
	_, err := l.Append(context.Background(), r)
	return err
}

// Query returns records matching f in time order.
func (l *Log) Query(ctx context.Context, f Filter) ([]Record, error) {
	q := `SELECT seq, ts, actor, on_behalf_of, action, object, decision, policies, request_id, details, prev_hash, hash FROM audit WHERE 1=1`
	var args []any
	add := func(cond string, v any) { q += " AND " + cond; args = append(args, v) }
	if f.Actor != "" {
		add("actor = ?", f.Actor)
	}
	if f.OnBehalfOf != "" {
		add("on_behalf_of = ?", f.OnBehalfOf)
	}
	if f.Object != "" {
		add("object = ?", f.Object)
	}
	if f.Action != "" {
		add("action = ?", f.Action)
	}
	if f.Decision != "" {
		add("decision = ?", f.Decision)
	}
	if !f.From.IsZero() {
		add("ts >= ?", f.From.UTC().Format(time.RFC3339Nano))
	}
	if !f.To.IsZero() {
		add("ts < ?", f.To.UTC().Format(time.RFC3339Nano))
	}
	q += " ORDER BY seq"
	if f.Limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", f.Limit)
	}
	rows, err := l.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Record
	for rows.Next() {
		r, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func scan(rows *sql.Rows) (Record, error) {
	var r Record
	var ts, pols, details string
	if err := rows.Scan(&r.Seq, &ts, &r.Actor, &r.OnBehalfOf, &r.Action, &r.Object, &r.Decision, &pols, &r.RequestID, &details, &r.PrevHash, &r.Hash); err != nil {
		return r, err
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return r, err
	}
	r.Time = t
	if pols != "" {
		r.Policies = strings.Split(pols, ",")
	}
	if details != "" {
		r.Details = json.RawMessage(details)
	}
	return r, nil
}

// Verify walks the chain and returns the seq of the first broken record, or 0 if intact.
func (l *Log) Verify(ctx context.Context) (int64, error) {
	recs, err := l.Query(ctx, Filter{})
	if err != nil {
		return 0, err
	}
	prev := genesis
	for _, r := range recs {
		if r.PrevHash != prev || hashOf(r) != r.Hash {
			return r.Seq, nil
		}
		prev = r.Hash
	}
	return 0, nil
}

// DB exposes the underlying handle for tests that simulate tampering.
func (l *Log) DB() *sql.DB { return l.db }
