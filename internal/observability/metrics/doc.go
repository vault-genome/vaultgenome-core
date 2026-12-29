// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package metrics is a small registry of metrics in the Prometheus text
// format. sagvd and acp-compute serve theirs from it.
//
// It is written with the standard library alone. Prometheus's own
// client (github.com/prometheus/client_golang) would bring its
// dependencies into every daemon, and the product takes few
// (docs/doctrine/ci-security-policy.md §3). What the daemons need of
// the format is small: counters, gauges and histograms, a few labels of
// low cardinality, deterministic ordering, strict HELP/TYPE emission.
//
// The text format emitted here matches what `promtool check metrics`
// accepts and what Grafana Agent / Prometheus scrape:
//
//	# HELP acp_compute_jobs_total Total jobs processed by outcome.
//	# TYPE acp_compute_jobs_total counter
//	acp_compute_jobs_total{outcome="success"} 42
//
// See https://prometheus.io/docs/instrumenting/exposition_formats/.
//
// # Contract
//
//   - Registration order is preserved by Registry.WriteMetricsTo so
//     that tests can assert deterministic output.
//   - Counter cells are addressed by an ordered serialisation of their
//     labels; Inc/Add with labels in any order write to the same cell.
//   - Label values are escaped per the exposition format: backslash,
//     double-quote, and newline are each prefixed with a backslash;
//     everything else passes through verbatim.
//   - Duplicate metric names panic at registration — a programmer
//     error, found when the daemon starts.
//   - Counter, Gauge and Histogram are safe for concurrent use.
//
// # Usage
//
//	reg := metrics.NewRegistry()
//	jobs := reg.NewCounter("acp_compute_jobs_total",
//	    "Total Return Path jobs processed, labelled by outcome.")
//	jobs.Inc(metrics.Label{Name: "outcome", Value: "success"})
//	_ = reg.WriteMetricsTo(os.Stdout)
//
// # Who makes one
//
// Only the programs under cmd make a Registry, and teemetrics adds its
// metrics to the one it is given. Every other package reports through
// callbacks and lets the program decide what to count.
package metrics
