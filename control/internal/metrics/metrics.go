// Package metrics exposes the Prometheus metrics of the control plane.
package metrics

import (
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Registry holds the metrics of the control plane.
type Registry struct {
	registry *prometheus.Registry

	mu sync.RWMutex

	// Connections is the number of connections currently open.
	Connections prometheus.Gauge
	// Sessions is the number of sessions currently known.
	Sessions prometheus.Gauge
	// Clients is the number of distinct clients known.
	Clients prometheus.Gauge
	// DirectoryEntries is the number of identities published in the
	// optional directory.
	DirectoryEntries prometheus.Gauge
	// Events is the total number of events received.
	Events prometheus.Counter
	// Errors is the total number of errors.
	Errors prometheus.Counter
	// Requests is the total number of API requests.
	Requests *prometheus.CounterVec
	// Latency is the latency of the API requests.
	Latency *prometheus.HistogramVec
	// StartedAt is the start time of the control plane.
	StartedAt time.Time

	// connections is the number of open connections, kept for the API.
	connections int
}

// New builds a registry with the metrics of the control plane.
func New() *Registry {
	registry := prometheus.NewRegistry()
	registry.MustRegister(collectors.NewGoCollector())
	registry.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))

	r := &Registry{
		registry: registry,
		Connections: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "accesspq",
			Subsystem: "control",
			Name:      "connections",
			Help:      "Number of connections currently open.",
		}),
		Sessions: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "accesspq",
			Subsystem: "control",
			Name:      "sessions",
			Help:      "Number of sessions currently known.",
		}),
		Clients: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "accesspq",
			Subsystem: "control",
			Name:      "clients",
			Help:      "Number of distinct clients known.",
		}),
		DirectoryEntries: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "accesspq",
			Subsystem: "control",
			Name:      "directory_entries",
			Help:      "Number of identities published in the directory.",
		}),
		Events: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: "accesspq",
			Subsystem: "control",
			Name:      "events_total",
			Help:      "Total number of events received.",
		}),
		Errors: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: "accesspq",
			Subsystem: "control",
			Name:      "errors_total",
			Help:      "Total number of errors.",
		}),
		Requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "accesspq",
			Subsystem: "control",
			Name:      "requests_total",
			Help:      "Total number of API requests, by method and route.",
		}, []string{"method", "route"}),
		Latency: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "accesspq",
			Subsystem: "control",
			Name:      "request_duration_seconds",
			Help:      "Latency of the API requests, by method and route.",
			Buckets:   prometheus.DefBuckets,
		}, []string{"method", "route"}),
		StartedAt: time.Now(),
	}

	registry.MustRegister(
		r.Connections,
		r.Sessions,
		r.Clients,
		r.DirectoryEntries,
		r.Events,
		r.Errors,
		r.Requests,
		r.Latency,
	)
	return r
}

// Handler returns the HTTP handler of the Prometheus endpoint.
func (r *Registry) Handler() http.Handler {
	return promhttp.HandlerFor(r.registry, promhttp.HandlerOpts{
		EnableOpenMetrics: true,
	})
}

// Registry exposes the underlying Prometheus registry.
func (r *Registry) Registry() *prometheus.Registry {
	return r.registry
}

// Uptime returns the uptime of the control plane.
func (r *Registry) Uptime() time.Duration {
	return time.Since(r.StartedAt)
}

// ConnectionCount returns the number of open connections.
func (r *Registry) ConnectionCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.connections
}

// SetCounts updates the gauges of the control plane.
func (r *Registry) SetCounts(connections, sessions, clients int) {
	r.mu.Lock()
	r.connections = connections
	r.mu.Unlock()
	r.Connections.Set(float64(connections))
	r.Sessions.Set(float64(sessions))
	r.Clients.Set(float64(clients))
}
