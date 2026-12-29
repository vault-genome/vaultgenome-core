// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// The daemon's metrics registry is the shared one of
// internal/observability/metrics. This file gives it the names this
// package uses; the format of the metrics is that package's.

import "github.com/vault-genome/vaultgenome-core/internal/observability/metrics"

// The aliases are the shared types themselves: *main.Registry and
// *metrics.Registry are one type, and values pass between the two
// packages without a conversion.
type (
	Registry = metrics.Registry
	Counter  = metrics.Counter
	Gauge    = metrics.Gauge
	Label    = metrics.Label
)

// NewRegistry forwards to metrics.NewRegistry.
func NewRegistry() *Registry { return metrics.NewRegistry() }
