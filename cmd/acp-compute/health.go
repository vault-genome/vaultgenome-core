// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// The daemon's health surface is the shared one of
// internal/observability/health. This file gives it the names this
// package uses.

import (
	"log/slog"

	"github.com/vault-genome/vaultgenome-core/internal/observability/health"
)

// The aliases are the shared types themselves.
type (
	healthState  = health.State
	HealthServer = health.Server
)

// newHealthState forwards to health.NewState.
func newHealthState() *healthState { return health.NewState() }

// NewHealthServer forwards to health.NewServer. *Registry is
// *metrics.Registry, so it passes through without a conversion.
func NewHealthServer(listenAddr string, state *healthState, registry *Registry, logger *slog.Logger) *HealthServer {
	return health.NewServer(listenAddr, state, registry, logger)
}
