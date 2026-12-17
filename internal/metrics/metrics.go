// Package metrics holds the Prometheus registry the control server serves
// on server.metrics_listen (PRD §13.14, §7.32). Subsystems register their
// collectors on the one Registry they are given, never on the client
// library's global registry, so tests can each have their own.
package metrics

import (
	"runtime"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

// Namespace starts the name of every Tidepool metric.
const Namespace = "tidepool"

// NewRegistry returns a registry with the Go runtime and process
// collectors and tidepool_build_info, a gauge of 1 labeled with the
// binary's version and Go version.
func NewRegistry(version string) *prometheus.Registry {
	reg := prometheus.NewRegistry()
	build := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: Namespace,
		Name:      "build_info",
		Help:      "A gauge of 1 labeled with the version of the running binary.",
	}, []string{"version", "goversion"})
	build.WithLabelValues(version, runtime.Version()).Set(1)
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		build,
	)
	return reg
}
