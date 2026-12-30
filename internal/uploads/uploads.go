// Package uploads lets a person add a file to a schema and read it back. The bytes are
// kept by a Store; what the file is, whose it is and where it is kept are a row beside
// the audit log, so an upload outlives a restart.
package uploads

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/model"
)

// TypeFile is the object type of an uploaded file.
const TypeFile = "file"

// Connector names where uploaded objects come from, in the audit log.
const Connector = "web-upload"

// Defaults of an upload.
const (
	DefaultMaxBytes = 100 << 20
	MaxDescription  = 4000
	MaxFileName     = 255
)

// DefaultExtensions are the kinds of file accepted when the configuration names none.
// Nothing a browser would run is here, and every file is sent as a download anyway.
var DefaultExtensions = []string{"csv", "tsv", "json", "jsonl", "parquet", "avro", "orc", "xlsx", "xls", "ods", "txt", "md", "pdf", "docx", "odt", "pptx",
	"yaml", "yml", "xml", "log", "sql", "py", "ipynb", "png", "jpg", "jpeg", "webp", "gif", "mp3", "wav", "m4a", "mp4", "zip", "gz"}

// File is one uploaded file.
type File struct {
	Object   string    `json:"object"`
	FileName string    `json:"file_name"`
	Size     int64     `json:"size"`
	SHA256   string    `json:"sha256"`
	Owner    string    `json:"owner"`
	Created  time.Time `json:"created"`
	// Folder is where people put the file, such as "reports/2026"; "" is the top.
	Folder string `json:"folder,omitempty"`
	// Version counts the contents the file has had; the first is 1.
	Version int `json:"version"`
	// Changed and ChangedBy say when and by whom the contents were last replaced.
	Changed   *time.Time `json:"changed,omitempty"`
	ChangedBy string     `json:"changed_by,omitempty"`

	// Source names the connected bucket the file lies in; empty for a file added here.
	Source string `json:"source,omitempty"`

	class, description, key string
	columns                 []model.Column
	remote                  *Source
}

// Request describes an upload.
type Request struct {
	Schema      string // catalog.schema
	Name        string // the object's name within the schema; derived from FileName when empty
	Class       string // the data class; the schema's default when empty
	FileName    string // the file's own name, with its extension
	Description string
	Folder      string // "a/b", or empty
}

// Errors a caller can tell apart.
var (
	ErrForbidden = errors.New("you may not add data to this schema")
	ErrNotFound  = errors.New("there is no such file, or you may not see it")
	ErrDenied    = errors.New("you may not read this file")
	ErrExists    = errors.New("the schema already has an object of this name")
	ErrInvalid   = errors.New("invalid upload")
	ErrAudit     = errors.New("the audit log is unavailable; nothing was done")
)

const tsLayout = "2006-01-02T15:04:05.000000000Z"

// Service takes uploads and serves them back.
type Service struct {
	Authz *authz.Authorizer
	Store Store
	// Record writes an audit record. An action is not done when its record cannot be written.
	Record     func(ctx context.Context, action, actor, object, decision, detail string) error
	MaxBytes   int64
	Extensions []string
	// Grace is how long a deleted file can be restored before it is removed for good.
	Grace time.Duration

	db       *sql.DB
	postgres bool
	// Sources are the connected buckets; remotes is what each held when it was last read.
	Sources []*Source
	remotes map[string]map[string]remote
	// settings says that the table of stored settings exists.
	settings bool
	// versions says that the table of earlier contents exists.
	versions bool
	now      func() time.Time

	mu    sync.Mutex
	known map[string]string // objects this process registered -> owner
	seen  map[string]int    // the version of each file whose columns are registered
}

// New prepares the uploads table in db, the audit log's database. When the table exists
// nothing is changed, so the service can run as a role that may only SELECT, INSERT,
// UPDATE and DELETE there.
func New(ctx context.Context, db *sql.DB, postgres bool, a *authz.Authorizer, store Store, record func(ctx context.Context, action, actor, object, decision, detail string) error) (*Service, error) {
	s := &Service{Authz: a, Store: store, Record: record, db: db, postgres: postgres, now: time.Now}
	id := "id INTEGER PRIMARY KEY AUTOINCREMENT"
	exists := `SELECT count(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'uploads'`
	if postgres {
		id = "id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY"
		exists = `SELECT to_regclass('uploads') IS NOT NULL`
	}
	var ready bool
	if err := db.QueryRowContext(ctx, exists).Scan(&ready); err != nil {
		return nil, fmt.Errorf("uploads: %w", err)
	}
	s.prepareSettings(ctx)
	if ready {
		return s, s.upgrade(ctx)
	}
	stmt := `CREATE TABLE IF NOT EXISTS uploads (` + id + `,
		object TEXT NOT NULL UNIQUE, file_name TEXT NOT NULL, size BIGINT NOT NULL, sha256 TEXT NOT NULL,
		data_class TEXT NOT NULL, owner TEXT NOT NULL, store_key TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
		created TEXT NOT NULL, deleted TEXT NOT NULL DEFAULT '', deleted_by TEXT NOT NULL DEFAULT '',
		delete_op TEXT NOT NULL DEFAULT '', purge_after TEXT NOT NULL DEFAULT '',
		columns TEXT NOT NULL DEFAULT '', folder TEXT NOT NULL DEFAULT '', version BIGINT NOT NULL DEFAULT 1,
		changed TEXT NOT NULL DEFAULT '', changed_by TEXT NOT NULL DEFAULT '')`
	if _, err := db.ExecContext(ctx, stmt); err != nil {
		return nil, fmt.Errorf("uploads: the table uploads does not exist and could not be created (%w); start ostrog once as the role that owns the audit table, then grant the service's role SELECT, INSERT, UPDATE and DELETE on uploads", err)
	}
	return s, s.upgrade(ctx)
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

// Limits returns the size limit and the accepted extensions.
func (s *Service) Limits() (int64, []string) {
	maxBytes, ext := s.MaxBytes, s.Extensions
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	if len(ext) == 0 {
		ext = DefaultExtensions
	}
	return maxBytes, append([]string(nil), ext...)
}

func (s *Service) record(ctx context.Context, action string, p model.Principal, object, decision, detail string) error {
	if s.Record == nil {
		return nil
	}
	if err := s.Record(ctx, action, p.Ref(), object, decision, detail); err != nil {
		return fmt.Errorf("%w: %w", ErrAudit, err)
	}
	return nil
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9_\-]+`)

// latin writes Cyrillic letters in Latin ones, as Ukrainian passports do, with the
// letters of other Cyrillic alphabets added.
var latin = strings.NewReplacer(
	"а", "a", "б", "b", "в", "v", "г", "h", "ґ", "g", "д", "d", "е", "e", "є", "ie", "ж", "zh", "з", "z", "и", "y", "і", "i", "ї", "i", "й", "i",
	"к", "k", "л", "l", "м", "m", "н", "n", "о", "o", "п", "p", "р", "r", "с", "s", "т", "t", "у", "u", "ф", "f", "х", "kh", "ц", "ts", "ч", "ch",
	"ш", "sh", "щ", "shch", "ь", "", "ю", "iu", "я", "ia", "ё", "e", "ы", "y", "э", "e", "ъ", "", "'", "", "’", "", "ʼ", "")

// nameFrom makes an object name of a file name: its stem in Latin letters, with anything
// a name cannot hold turned into an underscore. A name in another script
// becomes "file" and a random part; one without any letter or digit gives nothing.
func nameFrom(fileName string) string {
	stem := strings.TrimSuffix(fileName, filepath.Ext(fileName))
	for _, r := range stem {
		if r > unicode.MaxASCII {
			stem = latin.Replace(strings.ToLower(norm(stem)))
			break
		}
	}
	name := strings.Trim(unsafeName.ReplaceAllString(stem, "_"), "_-")
	if len(name) > 100 {
		name = name[:100]
	}
	if name == "" && strings.ContainsFunc(stem, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) {
		name = "file_" + newKey()[:8]
	}
	return name
}

// norm joins the letters that macOS writes in file names as two characters.
func norm(s string) string {
	return strings.NewReplacer("и\u0306", "й", "И\u0306", "Й", "і\u0308", "ї", "І\u0308", "Ї", "е\u0308", "ё", "Е\u0308", "Ё").Replace(s)
}

func newKey() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err) // the system's random source is broken; nothing sensible can continue
	}
	return hex.EncodeToString(b)
}

// Upload stores a file in a schema where p holds CREATE_VOLUME and registers it as an
// object of type "file" that p owns. The data class defaults to the schema's default
// and may not be above the schema's maximum. The upload is on record before the object
// exists; when the record cannot be written, nothing is kept.
func (s *Service) Upload(ctx context.Context, p model.Principal, req Request, body io.Reader) (File, error) {
	schema := req.Schema
	if p.Kind != model.KindUser || p.OnBehalfOf != nil || !model.ValidName(schema, 2, 2) || !s.Authz.Grants.Has(p, grants.CreateVolume, schema) {
		object := schema
		if !model.ValidName(schema, 2, 2) {
			object = "(invalid name)"
		}
		if err := s.record(ctx, "upload.refused", p, object, "deny", "no CREATE_VOLUME on the schema"); err != nil {
			return File{}, err
		}
		return File{}, ErrForbidden
	}
	maxBytes, extensions := s.Limits()
	fileName := filepath.Base(strings.ReplaceAll(req.FileName, `\`, "/"))
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(fileName), "."))
	name := req.Name
	if name == "" {
		name = nameFrom(fileName)
	}
	object := schema + "." + name
	class := req.Class
	if class == "" {
		class = s.Authz.Objects.SchemaDefault(schema)
	}
	switch {
	case req.FileName == "" || len(fileName) > MaxFileName || strings.ContainsAny(fileName, "\x00\r\n\""):
		return File{}, fmt.Errorf("%w: give the file's name", ErrInvalid)
	case !contains(extensions, ext):
		return File{}, fmt.Errorf("%w: files of type %q are not accepted; accepted: %s", ErrInvalid, ext, strings.Join(extensions, ", "))
	case !model.ValidName(object, 3, 3):
		return File{}, fmt.Errorf("%w: the name may hold letters, digits, '_' and '-'", ErrInvalid)
	case len(req.Description) > MaxDescription:
		return File{}, fmt.Errorf("%w: a description is at most %d characters", ErrInvalid, MaxDescription)
	case !validFolder(req.Folder):
		return File{}, fmt.Errorf("%w: %s", ErrInvalid, folderRule)
	case class == "":
		return File{}, fmt.Errorf("%w: the schema has no default data class; choose one", ErrInvalid)
	}
	if err := s.Authz.Objects.CheckClass(object, class); err != nil {
		return File{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if _, taken := s.Authz.Objects.Get(object); taken {
		return File{}, ErrExists
	}
	f := File{Object: object, FileName: fileName, Owner: p.Ref(), Created: s.now().UTC(), Folder: req.Folder, Version: 1, class: class, description: req.Description, key: newKey()}
	var err error
	if f.Size, f.SHA256, err = s.Store.Put(ctx, f.key, body, maxBytes); err != nil {
		return File{}, err
	}
	undo := func() { _ = s.Store.Delete(context.WithoutCancel(ctx), f.key) }
	f.columns = s.columnsOf(ctx, f.FileName, f.key)
	if _, err := s.db.ExecContext(ctx, s.q(`INSERT INTO uploads (object, file_name, size, sha256, data_class, owner, store_key, description, created, columns, folder, version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		f.Object, f.FileName, f.Size, f.SHA256, f.class, f.Owner, f.key, f.description, f.Created.Format(tsLayout), columnText(f.columns), f.Folder, f.Version); err != nil {
		undo()
		if s.taken(ctx, object) {
			return File{}, ErrExists
		}
		return File{}, fmt.Errorf("uploads: %w", err)
	}
	detail := fmt.Sprintf("%s: %s, %d bytes, sha256 %s, class %s", Connector, f.FileName, f.Size, f.SHA256, class)
	if err := s.record(ctx, "upload.create", p, object, "allow", detail); err != nil {
		_, _ = s.db.ExecContext(context.WithoutCancel(ctx), s.q(`DELETE FROM uploads WHERE object = ?`), object)
		undo()
		return File{}, err
	}
	if err := s.register(f); err != nil {
		return File{}, err
	}
	return f, nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (s *Service) taken(ctx context.Context, object string) bool {
	var n int
	err := s.db.QueryRowContext(ctx, s.q(`SELECT count(*) FROM uploads WHERE object = ?`), object).Scan(&n)
	return err == nil && n > 0
}

// register makes a stored upload a governed object that its uploader owns.
func (s *Service) register(f File) error {
	if _, known := s.Authz.Objects.Get(f.Object); !known {
		if _, err := s.Authz.Objects.Register(model.Resource{Name: f.Object, Type: TypeFile, Format: KindOf(f.FileName), DataClass: f.class, Comment: f.description, Columns: f.columns}); err != nil {
			return fmt.Errorf("uploads: %s: %w", f.Object, err)
		}
	}
	s.mu.Lock()
	if s.known == nil {
		s.known, s.seen = map[string]string{}, map[string]int{}
	}
	s.known[f.Object] = f.Owner
	was := s.seen[f.Object]
	s.seen[f.Object] = f.Version
	s.mu.Unlock()
	if was != 0 && was != f.Version {
		s.Authz.Objects.SetColumns(f.Object, f.columns) // new contents, taken here or by another process
	}
	return s.Authz.Grants.AdoptOwner(f.Object, f.Owner)
}

// close takes a deleted upload out of the registry of this process.
func (s *Service) close(object string) {
	s.mu.Lock()
	delete(s.known, object)
	delete(s.seen, object)
	s.mu.Unlock()
	s.Authz.Objects.Unregister(object)
}

const columns = `object, file_name, size, sha256, data_class, owner, store_key, description, created, columns, folder, version, changed, changed_by`

func scan(row interface{ Scan(...any) error }) (File, error) {
	var f File
	var created, cols, changed string
	if err := row.Scan(&f.Object, &f.FileName, &f.Size, &f.SHA256, &f.class, &f.Owner, &f.key, &f.description, &created, &cols, &f.Folder, &f.Version, &changed, &f.ChangedBy); err != nil {
		return File{}, err
	}
	f.columns = columnsFromText(cols)
	f.Changed = parsed(changed)
	var err error
	if f.Created, err = time.Parse(tsLayout, created); err != nil {
		return File{}, fmt.Errorf("uploads: stored time of %s: %w", f.Object, err)
	}
	return f, nil
}

// Load registers every stored upload that this process does not know yet. It runs at
// start and again on a schedule, so several processes see each other's uploads. An
// upload that can no longer be registered is skipped and reported.
func (s *Service) Load(ctx context.Context) error {
	// Read everything first: registering an object writes to the audit log, and with
	// SQLite that needs the one connection this query would still hold.
	files, err := s.live(ctx)
	if err != nil {
		return err
	}
	var errs []error
	live := map[string]bool{}
	for _, f := range files {
		live[f.Object] = true
		if err := s.register(f); err != nil {
			errs = append(errs, err)
		}
	}
	// What another process deleted is closed here too.
	s.mu.Lock()
	var gone []string
	for object := range s.known {
		if !live[object] {
			gone = append(gone, object)
		}
	}
	s.mu.Unlock()
	for _, object := range gone {
		s.close(object)
	}
	return errors.Join(errs...)
}

func (s *Service) live(ctx context.Context) ([]File, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+columns+` FROM uploads WHERE deleted = '' ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("uploads: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var files []File
	for rows.Next() {
		f, err := scan(rows)
		if err != nil {
			return nil, err
		}
		files = append(files, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("uploads: %w", err)
	}
	return files, nil
}

// Get returns the stored facts of an uploaded file that p may see.
func (s *Service) Get(ctx context.Context, p model.Principal, object string) (File, error) {
	if _, ok := s.Authz.Browse(p, object); !ok {
		return File{}, ErrNotFound
	}
	if f, ok := s.remoteFile(object); ok {
		return f, nil
	}
	f, err := scan(s.db.QueryRowContext(ctx, s.q(`SELECT `+columns+` FROM uploads WHERE object = ? AND deleted = ''`), object))
	if errors.Is(err, sql.ErrNoRows) {
		return File{}, ErrNotFound
	}
	return f, err
}

// MayRead reports whether p may read the file's bytes. A file cannot be filtered by row
// or masked by column, so a policy that would do either refuses the read as a whole.
func (s *Service) MayRead(p model.Principal, object string) bool {
	_, d := s.Authz.Read(p, object, nil)
	return d.Allow && len(d.RowFilters) == 0 && len(d.Masks) == 0
}

// Open returns the bytes of an uploaded file to a person who may read it. The read is
// on record before the bytes are handed out.
func (s *Service) Open(ctx context.Context, p model.Principal, object string) (File, io.ReadCloser, error) {
	f, err := s.Get(ctx, p, object)
	if err != nil {
		return File{}, nil, err
	}
	if !s.MayRead(p, object) {
		if err := s.record(ctx, "upload.read", p, object, "deny", ""); err != nil {
			return File{}, nil, err
		}
		return File{}, nil, ErrDenied
	}
	if err := s.record(ctx, "upload.read", p, object, "allow", fmt.Sprintf("%d bytes", f.Size)); err != nil {
		return File{}, nil, err
	}
	body, size, err := s.open(ctx, f)
	if err != nil {
		return File{}, nil, err
	}
	f.Size = size
	return f, body, nil
}

func parsed(at string) *time.Time {
	if t, err := time.Parse(tsLayout, at); err == nil {
		return &t
	}
	return nil // never replaced
}
