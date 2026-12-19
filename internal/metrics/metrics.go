// Package metrics is a small registry of counters, gauges and histograms that renders
// the Prometheus text exposition format. It has no dependencies, so the binary's
// supply chain stays short.
package metrics

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// DefaultBuckets suit request and write latencies, in seconds.
var DefaultBuckets = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// maxSeries caps the label combinations of one metric. A value past the cap is counted
// under the label value "other", so a caller-controlled label can never grow memory without bound.
const maxSeries = 200

// Registry holds metrics and renders them.
type Registry struct {
	mu      sync.Mutex
	metrics map[string]*metric
}

type metric struct {
	name, help, kind string
	labels           []string
	buckets          []float64

	mu     sync.Mutex
	series map[string]*series
	fn     func() float64
}

type series struct {
	values []string
	value  float64
	counts []uint64 // histogram: one per bucket
	sum    float64
	count  uint64
}

// New returns an empty registry.
func New() *Registry { return &Registry{metrics: map[string]*metric{}} }

func (r *Registry) register(m *metric) *metric {
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, ok := r.metrics[m.name]; ok {
		return old
	}
	m.series = map[string]*series{}
	r.metrics[m.name] = m
	return m
}

// Counter is a value that only goes up, partitioned by labels.
type Counter struct{ m *metric }

// Gauge is a value that is set, partitioned by labels.
type Gauge struct{ m *metric }

// Histogram counts observations into buckets, partitioned by labels.
type Histogram struct{ m *metric }

// Counter registers a counter, or returns the one already registered under name.
func (r *Registry) Counter(name, help string, labels ...string) *Counter {
	return &Counter{r.register(&metric{name: name, help: help, kind: "counter", labels: labels})}
}

// Gauge registers a gauge, or returns the one already registered under name.
func (r *Registry) Gauge(name, help string, labels ...string) *Gauge {
	return &Gauge{r.register(&metric{name: name, help: help, kind: "gauge", labels: labels})}
}

// GaugeFunc registers a gauge whose value is read when the metrics are rendered.
func (r *Registry) GaugeFunc(name, help string, f func() float64) {
	r.register(&metric{name: name, help: help, kind: "gauge", fn: f})
}

// Histogram registers a histogram with the given upper bounds (DefaultBuckets when nil).
func (r *Registry) Histogram(name, help string, buckets []float64, labels ...string) *Histogram {
	if len(buckets) == 0 {
		buckets = DefaultBuckets
	}
	b := append([]float64{}, buckets...)
	sort.Float64s(b)
	return &Histogram{r.register(&metric{name: name, help: help, kind: "histogram", labels: labels, buckets: b})}
}

// get returns the series for the label values, creating it. Missing values are empty,
// extra values are dropped.
func (m *metric) get(values []string) *series {
	vals := make([]string, len(m.labels))
	copy(vals, values)
	key := strings.Join(vals, "\x00")
	s, ok := m.series[key]
	if !ok {
		if len(m.series) >= maxSeries {
			for i := range vals {
				vals[i] = "other"
			}
			key = strings.Join(vals, "\x00")
			if s, ok = m.series[key]; ok {
				return s
			}
		}
		s = &series{values: vals, counts: make([]uint64, len(m.buckets))}
		m.series[key] = s
	}
	return s
}

// Inc adds one.
func (c *Counter) Inc(labelValues ...string) { c.Add(1, labelValues...) }

// Add adds v, which must not be negative.
func (c *Counter) Add(v float64, labelValues ...string) {
	if v < 0 || math.IsNaN(v) {
		return
	}
	c.m.mu.Lock()
	c.m.get(labelValues).value += v
	c.m.mu.Unlock()
}

// Set sets the gauge.
func (g *Gauge) Set(v float64, labelValues ...string) {
	g.m.mu.Lock()
	g.m.get(labelValues).value = v
	g.m.mu.Unlock()
}

// Observe records one observation.
func (h *Histogram) Observe(v float64, labelValues ...string) {
	if math.IsNaN(v) {
		return
	}
	h.m.mu.Lock()
	s := h.m.get(labelValues)
	for i, ub := range h.m.buckets {
		if v <= ub {
			s.counts[i]++
			break
		}
	}
	s.sum += v
	s.count++
	h.m.mu.Unlock()
}

var escaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func labelString(names, values []string, extra ...string) string {
	var parts []string
	for i, n := range names {
		parts = append(parts, n+`="`+escaper.Replace(values[i])+`"`)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		parts = append(parts, extra[i]+`="`+escaper.Replace(extra[i+1])+`"`)
	}
	if len(parts) == 0 {
		return ""
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func num(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// Write renders every metric in the Prometheus text format, sorted by name.
func (r *Registry) Write(w io.Writer) error {
	r.mu.Lock()
	names := make([]string, 0, len(r.metrics))
	for n := range r.metrics {
		names = append(names, n)
	}
	sort.Strings(names)
	ms := make([]*metric, 0, len(names))
	for _, n := range names {
		ms = append(ms, r.metrics[n])
	}
	r.mu.Unlock()

	var b strings.Builder
	for _, m := range ms {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", m.name, strings.NewReplacer(`\`, `\\`, "\n", `\n`).Replace(m.help), m.name, m.kind)
		if m.fn != nil {
			fmt.Fprintf(&b, "%s %s\n", m.name, num(m.fn()))
			continue
		}
		m.mu.Lock()
		keys := make([]string, 0, len(m.series))
		for k := range m.series {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			s := m.series[k]
			if m.kind != "histogram" {
				fmt.Fprintf(&b, "%s%s %s\n", m.name, labelString(m.labels, s.values), num(s.value))
				continue
			}
			var cum uint64
			for i, ub := range m.buckets {
				cum += s.counts[i]
				fmt.Fprintf(&b, "%s_bucket%s %d\n", m.name, labelString(m.labels, s.values, "le", num(ub)), cum)
			}
			fmt.Fprintf(&b, "%s_bucket%s %d\n", m.name, labelString(m.labels, s.values, "le", "+Inf"), s.count)
			fmt.Fprintf(&b, "%s_sum%s %s\n", m.name, labelString(m.labels, s.values), num(s.sum))
			fmt.Fprintf(&b, "%s_count%s %d\n", m.name, labelString(m.labels, s.values), s.count)
		}
		m.mu.Unlock()
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Handler serves the metrics.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_ = r.Write(w)
	})
}
