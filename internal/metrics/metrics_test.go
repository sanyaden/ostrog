package metrics

import (
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func render(t *testing.T, r *Registry) string {
	t.Helper()
	var b strings.Builder
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestCountersGaugesAndOrder(t *testing.T) {
	r := New()
	c := r.Counter("ostrog_things_total", "Things that happened.", "kind", "result")
	c.Inc("b", "ok")
	c.Inc("a", "ok")
	c.Add(2, "a", "ok")
	c.Add(-5, "a", "ok")         // ignored: counters never go down
	c.Add(math.NaN(), "a", "ok") // ignored
	c.Inc("only-one-value")      // the missing label is empty
	c.Inc("x", "y", "dropped")   // extra values are dropped
	g := r.Gauge("ostrog_level", "A level.")
	g.Set(3.5)
	g.Set(1.25)
	r.GaugeFunc("ostrog_computed", "Read at render time.", func() float64 { return 42 })
	r.GaugeFunc("ostrog_inf", "Infinite.", func() float64 { return math.Inf(1) })
	r.GaugeFunc("ostrog_neg_inf", "Negative infinite.", func() float64 { return math.Inf(-1) })

	got := render(t, r)
	want := `# HELP ostrog_computed Read at render time.
# TYPE ostrog_computed gauge
ostrog_computed 42
# HELP ostrog_inf Infinite.
# TYPE ostrog_inf gauge
ostrog_inf +Inf
# HELP ostrog_level A level.
# TYPE ostrog_level gauge
ostrog_level 1.25
# HELP ostrog_neg_inf Negative infinite.
# TYPE ostrog_neg_inf gauge
ostrog_neg_inf -Inf
# HELP ostrog_things_total Things that happened.
# TYPE ostrog_things_total counter
ostrog_things_total{kind="a",result="ok"} 3
ostrog_things_total{kind="b",result="ok"} 1
ostrog_things_total{kind="only-one-value",result=""} 1
ostrog_things_total{kind="x",result="y"} 1
`
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestHistogramIsCumulative(t *testing.T) {
	r := New()
	h := r.Histogram("ostrog_seconds", "Durations.", []float64{1, 0.1}, "path") // unsorted on purpose
	for _, v := range []float64{0.05, 0.1, 0.5, 1, 7} {
		h.Observe(v, "/a")
	}
	h.Observe(math.NaN(), "/a") // ignored
	got := render(t, r)
	for _, line := range []string{
		`ostrog_seconds_bucket{path="/a",le="0.1"} 2`,
		`ostrog_seconds_bucket{path="/a",le="1"} 4`,
		`ostrog_seconds_bucket{path="/a",le="+Inf"} 5`,
		`ostrog_seconds_sum{path="/a"} 8.65`,
		`ostrog_seconds_count{path="/a"} 5`,
		`# TYPE ostrog_seconds histogram`,
	} {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("missing %q in:\n%s", line, got)
		}
	}
	if d := r.Histogram("ostrog_default_seconds", "Default buckets.", nil); len(d.m.buckets) != len(DefaultBuckets) {
		t.Fatalf("default buckets: %v", d.m.buckets)
	}
}

func TestLabelValuesAndHelpAreEscaped(t *testing.T) {
	r := New()
	r.Counter("ostrog_escaped_total", "Line one\nline \\ two.", "v").Inc("a\"b\\c\nd")
	got := render(t, r)
	if !strings.Contains(got, `ostrog_escaped_total{v="a\"b\\c\nd"} 1`) {
		t.Fatalf("label value is not escaped:\n%s", got)
	}
	if !strings.Contains(got, `# HELP ostrog_escaped_total Line one\nline \\ two.`) {
		t.Fatalf("help is not escaped:\n%s", got)
	}
	if strings.Count(got, "\n") != 3 {
		t.Fatalf("a value must never add a line:\n%s", got)
	}
}

func TestSeriesAreCapped(t *testing.T) {
	r := New()
	c := r.Counter("ostrog_capped_total", "Caller-controlled label.", "who")
	for i := 0; i < maxSeries+50; i++ {
		c.Inc("caller-" + strconv.Itoa(i))
	}
	c.Inc("caller-0") // an existing series keeps counting
	got := render(t, r)
	if n := strings.Count(got, "ostrog_capped_total{"); n != maxSeries+1 {
		t.Fatalf("series = %d, want %d plus one overflow series", n, maxSeries)
	}
	if !strings.Contains(got, `ostrog_capped_total{who="other"} 50`) || !strings.Contains(got, `ostrog_capped_total{who="caller-0"} 2`) {
		t.Fatalf("overflow must be counted under other:\n%s", got[:300])
	}
}

func TestRegisteringTwiceReturnsTheSameMetric(t *testing.T) {
	r := New()
	r.Counter("ostrog_same_total", "First.").Inc()
	r.Counter("ostrog_same_total", "Second.").Inc()
	if got := render(t, r); !strings.Contains(got, "ostrog_same_total 2\n") || strings.Contains(got, "Second.") {
		t.Fatalf("got:\n%s", got)
	}
}

func TestConcurrentUse(t *testing.T) {
	r := New()
	c := r.Counter("ostrog_parallel_total", "Parallel.", "n")
	h := r.Histogram("ostrog_parallel_seconds", "Parallel.", nil)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				c.Inc(strconv.Itoa(i % 2))
				h.Observe(0.01)
				_ = r.Write(&strings.Builder{})
			}
		}(i)
	}
	wg.Wait()
	got := render(t, r)
	if !strings.Contains(got, `ostrog_parallel_total{n="0"} 2000`) || !strings.Contains(got, "ostrog_parallel_seconds_count 4000") {
		t.Fatalf("lost updates:\n%s", got)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestHandlerAndWriteError(t *testing.T) {
	r := New()
	r.Counter("ostrog_served_total", "Served.").Inc()
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain; version=0.0.4") ||
		!strings.Contains(rec.Body.String(), "ostrog_served_total 1") {
		t.Fatalf("handler: %d %q %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	if err := r.Write(failingWriter{}); err == nil {
		t.Fatal("a failed write must be reported")
	}
}
