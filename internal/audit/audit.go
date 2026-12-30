// Package audit is the append-only, hash-chained audit log, kept in SQLite or PostgreSQL.
package audit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // PostgreSQL driver, registered as "pgx"
	_ "modernc.org/sqlite"             // pure-Go SQLite driver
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
	Actor, OnBehalfOf, Object, Action, Decision, RequestID string
	From, To                                               time.Time
	// Text matches any part of the actor, the action or the object, without case.
	// Action may name several, with commas between them; one that ends in "*" matches
	// every action that begins with the rest.
	Text string
	// Before, when set, leaves only the records with a lower sequence number.
	Before int64
	// Newest returns the latest matching records first; otherwise the earliest come first.
	Newest bool
	// Limit caps the number of records. Zero means DefaultLimit; the cap is MaxLimit.
	Limit int
}

// Limits on one query.
const (
	DefaultLimit = 1000
	MaxLimit     = 10000
)

// Field limits. Oversized values are refused, so one caller cannot bloat the log.
const (
	maxField   = 1024
	maxDetails = 64 << 10
)

// Log is an append-only audit log, stored in a SQLite file or in PostgreSQL.
//
// In SQLite one process owns the file. In PostgreSQL any number of processes may append
// to the same log: each append takes a transaction-scoped advisory lock, so the records
// of all writers form one gapless chain.
type Log struct {
	db       *sql.DB
	postgres bool
	mu       sync.Mutex
	now      func() time.Time
	observe  func(Record, time.Duration, error)
}

// Observe registers a function called after every append with the record, how long the
// append took and its error. It is meant for metrics and must not block.
func (l *Log) Observe(f func(r Record, took time.Duration, err error)) { l.observe = f }

const schema = `
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  on_behalf_of TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  object TEXT NOT NULL DEFAULT '',
  decision TEXT NOT NULL DEFAULT '',
  policies TEXT NOT NULL DEFAULT '[]',
  request_id TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '',
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_actor_ts ON audit(actor, ts);
CREATE INDEX IF NOT EXISTS audit_obo_ts ON audit(on_behalf_of, ts);
CREATE INDEX IF NOT EXISTS audit_object_ts ON audit(object, ts);
CREATE INDEX IF NOT EXISTS audit_request ON audit(request_id);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
`

// pgLockKey is the advisory lock that serialises appends and schema changes across
// processes. The value is arbitrary ("ostrog" and a 1 in ASCII); it only has to be the same everywhere.
const pgLockKey int64 = 0x6f7374726f670001

// pgSchema needs PostgreSQL 14 or newer (CREATE OR REPLACE TRIGGER).
const pgSchema = `
CREATE TABLE IF NOT EXISTS audit (
  seq BIGINT PRIMARY KEY,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  on_behalf_of TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  object TEXT NOT NULL DEFAULT '',
  decision TEXT NOT NULL DEFAULT '',
  policies TEXT NOT NULL DEFAULT '[]',
  request_id TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '',
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_actor_ts ON audit(actor, ts);
CREATE INDEX IF NOT EXISTS audit_obo_ts ON audit(on_behalf_of, ts);
CREATE INDEX IF NOT EXISTS audit_object_ts ON audit(object, ts);
CREATE INDEX IF NOT EXISTS audit_request ON audit(request_id);
CREATE OR REPLACE FUNCTION ostrog_audit_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit log is append-only';
END;
$$ LANGUAGE plpgsql;
CREATE OR REPLACE TRIGGER audit_no_change BEFORE UPDATE OR DELETE ON audit
  FOR EACH ROW EXECUTE FUNCTION ostrog_audit_append_only();
CREATE OR REPLACE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit
  FOR EACH STATEMENT EXECUTE FUNCTION ostrog_audit_append_only();
`

// OpenPostgres opens the log in a PostgreSQL database (version 14 or newer), creating the
// table and its append-only triggers when they are missing. dsn is a connection URL or
// a key=value connection string.
func OpenPostgres(ctx context.Context, dsn string) (*Log, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("audit: PostgreSQL connection string is required")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	db.SetMaxOpenConns(8)
	db.SetConnMaxIdleTime(5 * time.Minute)
	l := &Log{db: db, postgres: true, now: time.Now}
	if err := l.migratePostgres(ctx); err != nil {
		_ = db.Close()
		// The driver's error can repeat the connection string; never pass a password on.
		return nil, fmt.Errorf("audit: PostgreSQL: %s", redactDSN(err.Error(), dsn))
	}
	return l, nil
}

// pgReady reports whether the table and both append-only triggers are in place.
const pgReady = `SELECT to_regclass('audit') IS NOT NULL AND (
  SELECT count(*) FROM pg_trigger
  WHERE tgrelid = to_regclass('audit') AND NOT tgisinternal AND tgname IN ('audit_no_change', 'audit_no_truncate')) = 2`

// migratePostgres creates the schema under the append lock, so that processes starting
// at the same moment do not race each other. When the table and its triggers exist
// already, nothing is changed: the service can then run as a role that may only
// SELECT and INSERT, and cannot drop the triggers that keep the log append-only.
func (l *Log) migratePostgres(ctx context.Context) error {
	var ready bool
	if err := l.db.QueryRowContext(ctx, pgReady).Scan(&ready); err != nil {
		return err
	}
	if ready {
		return nil
	}
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, pgLockKey); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, pgSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// redactDSN removes the connection string and its password from an error text.
func redactDSN(msg, dsn string) string {
	msg = strings.ReplaceAll(msg, dsn, "[connection string]")
	if u, err := url.Parse(dsn); err == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok && pw != "" {
			msg = strings.ReplaceAll(msg, pw, "[password]")
			msg = strings.ReplaceAll(msg, url.QueryEscape(pw), "[password]")
		}
	}
	for _, f := range strings.Fields(dsn) {
		if v, ok := strings.CutPrefix(f, "password="); ok && v != "" {
			msg = strings.ReplaceAll(msg, v, "[password]")
		}
	}
	return msg
}

// q adapts a statement written with ? placeholders to the database in use.
func (l *Log) q(stmt string) string {
	if !l.postgres {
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

// tsLayout is fixed width, so that timestamps sort as text exactly as they sort in time.
const tsLayout = "2006-01-02T15:04:05.000000000Z"

// Open opens or creates the log at path (a file path, or ":memory:").
// A new file is created readable by its owner only.
func Open(path string) (*Log, error) {
	if path == "" {
		return nil, errors.New("audit: database path is required")
	}
	dsn := path
	if path != ":memory:" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- the path comes from the operator's configuration
		if err != nil {
			return nil, fmt.Errorf("audit: %w", err)
		}
		if err := f.Close(); err != nil {
			return nil, fmt.Errorf("audit: %w", err)
		}
		dsn = "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(context.Background(), schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("audit schema: %w", err)
	}
	return &Log{db: db, now: time.Now}, nil
}

// Backend names where the log is stored: "postgres" or "sqlite".
func (l *Log) Backend() string {
	if l.postgres {
		return "postgres"
	}
	return "sqlite"
}

// SetClock replaces the time source, for tests.
func (l *Log) SetClock(now func() time.Time) { l.now = now }

// Close closes the log.
func (l *Log) Close() error { return l.db.Close() }

// Genesis is the previous-hash value of the first record.
const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// hashOf hashes the JSON array of every field, so no two different records can
// produce the same input, whatever characters their fields hold.
func hashOf(r Record) string {
	pols := r.Policies
	if pols == nil {
		pols = []string{}
	}
	b, err := json.Marshal([]any{r.PrevHash, r.Time.UTC().Format(tsLayout), r.Actor, r.OnBehalfOf, r.Action, r.Object,
		r.Decision, pols, r.RequestID, string(r.Details)})
	if err != nil { // strings and string slices always marshal
		panic(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func check(r Record) error {
	if r.Actor == "" || r.Action == "" {
		return errors.New("audit record needs actor and action")
	}
	for name, v := range map[string]string{"actor": r.Actor, "on_behalf_of": r.OnBehalfOf, "action": r.Action,
		"object": r.Object, "decision": r.Decision, "request_id": r.RequestID} {
		if len(v) > maxField {
			return fmt.Errorf("audit record field %s is longer than %d bytes", name, maxField)
		}
	}
	if len(r.Details) > maxDetails {
		return fmt.Errorf("audit record details are longer than %d bytes", maxDetails)
	}
	if len(r.Details) > 0 && !json.Valid(r.Details) {
		return errors.New("audit record details must be valid JSON")
	}
	return nil
}

// Append adds a record, chaining it to the previous one. Seq, Time, PrevHash and Hash are set by the log.
func (l *Log) Append(ctx context.Context, r Record) (Record, error) {
	start := time.Now()
	out, err := l.append(ctx, r)
	if err != nil && ctx.Err() != nil {
		// The caller went away or ran out of time. Say so, whatever the driver reported.
		err = errors.Join(ctx.Err(), err)
	}
	if l.observe != nil {
		if err != nil {
			out = r
		}
		l.observe(out, time.Since(start), err)
	}
	return out, err
}

func (l *Log) append(ctx context.Context, r Record) (Record, error) {
	if err := check(r); err != nil {
		return Record{}, err
	}
	pols, err := json.Marshal(append([]string{}, r.Policies...))
	if err != nil {
		return Record{}, err
	}
	if !l.postgres {
		// One process owns a SQLite file; the mutex orders its writers.
		l.mu.Lock()
		defer l.mu.Unlock()
	}
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return Record{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if l.postgres {
		// Held until commit or rollback: every writer, in any process, appends in turn.
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, pgLockKey); err != nil {
			return Record{}, err
		}
	}
	prev := Genesis
	var prevSeq int64
	if err := tx.QueryRowContext(ctx, `SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1`).Scan(&prevSeq, &prev); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Record{}, err
	}
	r.Time = l.now().UTC()
	r.PrevHash = prev
	if len(r.Details) == 0 {
		r.Details = nil
	}
	r.Hash = hashOf(r)
	args := []any{r.Time.Format(tsLayout), r.Actor, r.OnBehalfOf, r.Action, r.Object, r.Decision,
		string(pols), r.RequestID, string(r.Details), r.PrevHash, r.Hash}
	if l.postgres {
		// The number is assigned here, under the lock, so the chain has no gaps even when
		// a transaction rolls back. A database sequence would leave holes.
		r.Seq = prevSeq + 1
		_, err = tx.ExecContext(ctx, l.q(`INSERT INTO audit(ts, actor, on_behalf_of, action, object, decision, policies, request_id, details, prev_hash, hash, seq)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`), append(args, r.Seq)...)
		if err != nil {
			return Record{}, err
		}
	} else {
		res, err := tx.ExecContext(ctx, `INSERT INTO audit(ts, actor, on_behalf_of, action, object, decision, policies, request_id, details, prev_hash, hash)
			VALUES(?,?,?,?,?,?,?,?,?,?,?)`, args...)
		if err != nil {
			return Record{}, err
		}
		if r.Seq, err = res.LastInsertId(); err != nil {
			return Record{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return Record{}, err
	}
	return r, nil
}

// Write appends a record and returns only the error, for callers that do not need the stored record.
func (l *Log) Write(ctx context.Context, r Record) error {
	_, err := l.Append(ctx, r)
	return err
}

const selectCols = `SELECT seq, ts, actor, on_behalf_of, action, object, decision, policies, request_id, details, prev_hash, hash FROM audit`

// Query returns records matching f in the order they were written.
func (l *Log) Query(ctx context.Context, f Filter) ([]Record, error) {
	conds, args := f.where()
	order := " ORDER BY seq LIMIT ?"
	if f.Newest {
		order = " ORDER BY seq DESC LIMIT ?"
	}
	q := selectCols
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	if limit > MaxLimit {
		limit = MaxLimit
	}
	q += order
	args = append(args, limit)
	rows, err := l.db.QueryContext(ctx, l.q(q), args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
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

// likeEscape makes text match itself in a LIKE pattern.
var likeEscape = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

func (f Filter) where() (conds []string, args []any) {
	add := func(cond string, v ...any) { conds = append(conds, cond); args = append(args, v...) }
	for _, c := range []struct{ column, value string }{{"actor", f.Actor}, {"on_behalf_of", f.OnBehalfOf}, {"object", f.Object}, {"decision", f.Decision}, {"request_id", f.RequestID}} {
		if c.value != "" {
			add(c.column+" = ?", c.value)
		}
	}
	if f.Action != "" {
		var either []string
		var vals []any
		for _, a := range strings.Split(f.Action, ",") {
			if prefix, wide := strings.CutSuffix(a, "*"); wide {
				either = append(either, `action LIKE ? ESCAPE '\'`)
				vals = append(vals, likeEscape.Replace(prefix)+"%")
			} else {
				either = append(either, "action = ?")
				vals = append(vals, a)
			}
		}
		add("("+strings.Join(either, " OR ")+")", vals...)
	}
	if f.Text != "" {
		p := "%" + likeEscape.Replace(strings.ToLower(f.Text)) + "%"
		add(`(lower(actor) LIKE ? ESCAPE '\' OR lower(action) LIKE ? ESCAPE '\' OR lower(object) LIKE ? ESCAPE '\')`, p, p, p)
	}
	if !f.From.IsZero() {
		add("ts >= ?", f.From.UTC().Format(tsLayout))
	}
	if !f.To.IsZero() {
		add("ts < ?", f.To.UTC().Format(tsLayout))
	}
	if f.Before > 0 {
		add("seq < ?", f.Before)
	}
	return conds, args
}

// Tally is how many records hold a value.
type Tally struct {
	Value string `json:"value"`
	Count int64  `json:"count"`
}

// Summary counts the records that match a filter, whatever its limit.
type Summary struct {
	Total int64 `json:"total"`
	// Bucket is "hour" or "day"; Times counts the records of each, in UTC, oldest first,
	// and Denied those of them that are refusals.
	Bucket    string  `json:"bucket"`
	Times     []Tally `json:"times"`
	Denied    []Tally `json:"denied"`
	Decisions []Tally `json:"decisions"`
	Actions   []Tally `json:"actions"`
	Actors    []Tally `json:"actors"`
	Objects   []Tally `json:"objects"`
}

// SummaryTop is how many values of each kind a summary lists.
const SummaryTop = 10

// maxBuckets bounds the times of a summary; the latest are kept.
const maxBuckets = 400

// Summarize counts the matching records by time, decision, action, actor and object.
// Times are by the hour when the filter begins less than three days ago, else by the day.
func (l *Log) Summarize(ctx context.Context, f Filter) (Summary, error) {
	f.Before = 0
	out := Summary{Bucket: "day"}
	width := "10" // the length of "2006-01-02"
	if !f.From.IsZero() && l.now().Sub(f.From) <= 73*time.Hour {
		out.Bucket, width = "hour", "13"
	}
	conds, args := f.where()
	tally := func(expr, extra, order string, limit int) ([]Tally, error) {
		all := append(append([]string(nil), conds...), extra)
		q := "SELECT " + expr + " AS v, count(*) AS n FROM audit WHERE " + strings.Join(all, " AND ") + " GROUP BY 1 ORDER BY " + order + " LIMIT " + strconv.Itoa(limit) // #nosec G202 -- every part is a constant of this file; values are bound
		rows, err := l.db.QueryContext(ctx, l.q(q), args...)
		if err != nil {
			return nil, err
		}
		defer func() { _ = rows.Close() }()
		list := []Tally{}
		for rows.Next() {
			var t Tally
			if err := rows.Scan(&t.Value, &t.Count); err != nil {
				return nil, err
			}
			list = append(list, t)
		}
		return list, rows.Err()
	}
	when := "substr(ts, 1, " + width + ")"
	const most = "n DESC, v"
	var err error
	for _, x := range []struct {
		into               *[]Tally
		expr, extra, order string
		limit              int
	}{
		{&out.Times, when, "1 = 1", "v DESC", maxBuckets},
		{&out.Denied, when, "decision = 'deny'", "v DESC", maxBuckets},
		{&out.Decisions, "decision", "1 = 1", most, SummaryTop},
		{&out.Actions, "action", "1 = 1", most, SummaryTop},
		{&out.Actors, "actor", "1 = 1", most, SummaryTop},
		{&out.Objects, "object", "object <> ''", most, SummaryTop},
	} {
		if *x.into, err = tally(x.expr, x.extra, x.order, x.limit); err != nil {
			return Summary{}, err
		}
	}
	for _, list := range [][]Tally{out.Times, out.Denied} {
		for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
			list[i], list[j] = list[j], list[i]
		}
	}
	for _, d := range out.Decisions {
		out.Total += d.Count
	}
	return out, nil
}

func scan(rows *sql.Rows) (Record, error) {
	var r Record
	var ts, pols, details string
	if err := rows.Scan(&r.Seq, &ts, &r.Actor, &r.OnBehalfOf, &r.Action, &r.Object, &r.Decision, &pols, &r.RequestID, &details, &r.PrevHash, &r.Hash); err != nil {
		return r, err
	}
	t, err := time.Parse(tsLayout, ts)
	if err != nil {
		return r, fmt.Errorf("record %d: %w", r.Seq, err)
	}
	r.Time = t
	if err := json.Unmarshal([]byte(pols), &r.Policies); err != nil {
		return r, fmt.Errorf("record %d: policies: %w", r.Seq, err)
	}
	if len(r.Policies) == 0 {
		r.Policies = nil
	}
	if details != "" {
		r.Details = json.RawMessage(details)
	}
	return r, nil
}

// Head describes the end of the chain. Publishing it somewhere the log's storage
// cannot reach (a ticket, another system) lets a later check detect that records
// were cut off the end, which the chain alone cannot show.
type Head struct {
	Count int64  `json:"count"`
	Seq   int64  `json:"seq"`
	Hash  string `json:"hash"`
}

// VerifyResult is the outcome of walking the chain.
type VerifyResult struct {
	// FirstBroken is the seq of the first record that fails, or 0 if the chain is intact.
	FirstBroken int64 `json:"first_broken_seq"`
	Head        Head  `json:"head"`
}

// Verify walks the whole chain without loading it into memory. A record is broken if its
// content no longer matches its hash, if it does not point at the record before it, or if
// records are missing in between.
func (l *Log) Verify(ctx context.Context) (VerifyResult, error) {
	var res VerifyResult
	res.Head.Hash = Genesis
	rows, err := l.db.QueryContext(ctx, selectCols+" ORDER BY seq")
	if err != nil {
		return res, err
	}
	defer func() { _ = rows.Close() }()
	prev := Genesis
	var prevSeq int64
	for rows.Next() {
		r, err := scan(rows)
		if err != nil {
			// A record that no longer parses has been tampered with.
			if res.FirstBroken == 0 {
				res.FirstBroken = r.Seq
			}
			continue
		}
		res.Head.Count++
		res.Head.Seq, res.Head.Hash = r.Seq, r.Hash
		if res.FirstBroken == 0 && (r.Seq != prevSeq+1 || r.PrevHash != prev || hashOf(r) != r.Hash) {
			res.FirstBroken = r.Seq
		}
		prev, prevSeq = r.Hash, r.Seq
	}
	return res, rows.Err()
}

// DB exposes the underlying handle for tests that simulate tampering.
func (l *Log) DB() *sql.DB { return l.db }
