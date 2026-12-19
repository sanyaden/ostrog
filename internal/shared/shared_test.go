package shared

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/testenv"
)

var ctx = context.Background()

// exercise runs the same checks against any store; two is a second handle on the same
// entries, as another process would hold.
func exercise(t *testing.T, one, two *Store) {
	t.Helper()
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	one.SetClock(clock)
	two.SetClock(clock)
	later := now.Add(time.Minute)

	if _, ok, err := one.Get(ctx, "session", "a"); ok || err != nil {
		t.Fatalf("an empty store: %v %v", ok, err)
	}
	if err := one.Put(ctx, "session", "a", "first", later); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := two.Get(ctx, "session", "a"); !ok || v != "first" || err != nil {
		t.Fatalf("the other process reads it: %q %v %v", v, ok, err)
	}
	if _, ok, _ := two.Get(ctx, "login", "a"); ok {
		t.Fatal("kinds do not mix")
	}
	if err := two.Put(ctx, "session", "a", "second", later); err != nil {
		t.Fatal(err)
	}
	if v, _, _ := one.Get(ctx, "session", "a"); v != "second" {
		t.Fatalf("put replaces: %q", v)
	}
	// An entry is gone at its expiry, for Get and for Take.
	now = later
	if _, ok, _ := one.Get(ctx, "session", "a"); ok {
		t.Fatal("an expired entry is read")
	}
	if _, ok, _ := one.Take(ctx, "session", "a"); ok {
		t.Fatal("an expired entry is taken")
	}
	// Take hands an entry to exactly one caller.
	if err := one.Put(ctx, "login", "s", "state", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	got := make(chan string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		s := one
		if i%2 == 1 {
			s = two
		}
		go func() {
			defer wg.Done()
			if v, ok, err := s.Take(ctx, "login", "s"); err == nil && ok {
				got <- v
			}
		}()
	}
	wg.Wait()
	close(got)
	if n := len(got); n != 1 {
		t.Fatalf("%d callers took one entry", n)
	}
	if _, ok, _ := one.Take(ctx, "login", "missing"); ok {
		t.Fatal("a missing entry is taken")
	}
	// Add keeps to the maximum of live entries and makes room when entries expire.
	for _, k := range []string{"x", "y"} {
		if err := one.Add(ctx, "few", k, k, now.Add(time.Minute), 2); err != nil {
			t.Fatal(err)
		}
	}
	if err := two.Add(ctx, "few", "z", "z", now.Add(time.Hour), 2); !errors.Is(err, ErrFull) {
		t.Fatalf("a third entry of two: %v", err)
	}
	if err := one.Delete(ctx, "few", "x"); err != nil {
		t.Fatal(err)
	}
	if err := one.Delete(ctx, "few", "x"); err != nil {
		t.Fatalf("deleting what is not there: %v", err)
	}
	if err := two.Add(ctx, "few", "z", "z", now.Add(time.Hour), 2); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute) // y expired, z lives
	if err := one.Add(ctx, "few", "w", "w", now.Add(time.Hour), 2); err != nil {
		t.Fatalf("an expired entry still counts: %v", err)
	}
	if _, ok, _ := one.Get(ctx, "few", "z"); !ok {
		t.Fatal("a live entry was swept")
	}
}

func TestInMemory(t *testing.T) {
	s := Memory()
	if s.InDatabase() {
		t.Fatal()
	}
	exercise(t, s, s)
}

func TestInSQLite(t *testing.T) {
	log, err := audit.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	one, err := Open(ctx, log.DB(), false)
	if err != nil {
		t.Fatal(err)
	}
	two, err := Open(ctx, log.DB(), false) // the table is there already
	if err != nil || !two.InDatabase() {
		t.Fatal(err)
	}
	exercise(t, one, two)
	// Every call fails closed when the database is gone, and says where.
	_ = log.Close()
	later := time.Now().Add(time.Hour)
	fails := map[string]error{"put": one.Put(ctx, "k", "a", "v", later), "add": one.Add(ctx, "k", "a", "v", later, 5), "delete": one.Delete(ctx, "k", "a")}
	_, _, fails["get"] = one.Get(ctx, "k", "a")
	_, _, fails["take"] = one.Take(ctx, "k", "a")
	_, fails["open"] = Open(ctx, log.DB(), false)
	for name, err := range fails {
		if err == nil || !strings.HasPrefix(err.Error(), "shared state:") {
			t.Errorf("%s on a closed database: %v", name, err)
		}
	}
}

func TestInPostgres(t *testing.T) {
	dsn := testenv.PostgresSchema(t)
	a, err := audit.OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	b, err := audit.OpenPostgres(ctx, dsn) // a second process with its own connections
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	one, err := Open(ctx, a.DB(), true)
	if err != nil {
		t.Fatal(err)
	}
	two, err := Open(ctx, b.DB(), true)
	if err != nil {
		t.Fatal(err)
	}
	exercise(t, one, two)
}
