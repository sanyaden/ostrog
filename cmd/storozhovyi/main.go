// Command storozhovyi writes the watchman's report on a period of the audit log. It
// only reads the log: it is not part of the service and the service does not need it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sanyaden/ostrog/internal/config"
	"github.com/sanyaden/ostrog/internal/storozhovyi"
)

const usage = `storozhovyi report (-db audit.db | -postgres-dsn-env NAME) [-to 2026-12-21] [-days 7] [-format markdown|json] [-top 20] [-out file]

Reads one period of the audit log, and the period before it, and reports who reaches
which objects by which way, where requests are refused and what changed. The log is
opened read-only. -to is a day (its start, UTC) or an RFC 3339 time; the default is the
start of today, UTC. Without -out the report goes to standard output.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, time.Now)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, now func() time.Time) int {
	if len(args) < 1 || args[0] != "report" {
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	if err := report(ctx, args[1:], stdout, now); err != nil {
		_, _ = fmt.Fprintln(stderr, "storozhovyi:", err)
		return 1
	}
	return 0
}

func parseTo(v string, now time.Time) (time.Time, error) {
	if v == "" {
		return now.UTC().Truncate(24 * time.Hour), nil
	}
	if t, err := time.Parse("2006-01-02", v); err == nil {
		return t, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}, errors.New("-to must be a day (2026-12-21) or an RFC 3339 time")
	}
	return t.UTC(), nil
}

func report(ctx context.Context, args []string, stdout io.Writer, now func() time.Time) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	db := fs.String("db", "", "audit database file (SQLite)")
	pgEnv := fs.String("postgres-dsn-env", "", "environment variable holding the PostgreSQL connection string, when the log lives there")
	toFlag := fs.String("to", "", "end of the period: a day or an RFC 3339 time")
	days := fs.Int("days", 7, "length of the period in days")
	format := fs.String("format", "markdown", "markdown or json")
	top := fs.Int("top", 20, "rows per table")
	out := fs.String("out", "", "file to write the report to, readable by its owner only")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch {
	case fs.NArg() > 0:
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	case (*db == "") == (*pgEnv == ""):
		return errors.New("give exactly one of -db and -postgres-dsn-env")
	case *days < 1 || *days > 366:
		return errors.New("-days must be between 1 and 366")
	case *top < 1 || *top > 1000:
		return errors.New("-top must be between 1 and 1000")
	case *format != "markdown" && *format != "json":
		return errors.New("-format must be markdown or json")
	}
	to, err := parseTo(*toFlag, now())
	if err != nil {
		return err
	}

	var src *storozhovyi.Reader
	if *pgEnv != "" {
		dsn, err := config.Secret("-postgres-dsn-env", *pgEnv, 1)
		if err != nil {
			return err
		}
		if src, err = storozhovyi.OpenPostgres(dsn); err != nil {
			return err
		}
	} else if src, err = storozhovyi.OpenSQLite(*db); err != nil {
		return err
	}
	defer func() { _ = src.Close() }()

	rep, err := storozhovyi.Build(ctx, src, storozhovyi.Options{To: to, Days: *days, Top: *top})
	if err != nil {
		return err
	}
	w := stdout
	if *out != "" {
		// The report names people and objects: only its owner reads the file.
		f, err := os.OpenFile(*out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- the path comes from the operator
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		w = f
	}
	if *format == "json" {
		return rep.JSON(w)
	}
	return rep.Markdown(w)
}
