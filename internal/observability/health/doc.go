// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package health is the liveness and readiness latch of a daemon, and
// the HTTP listener that shows it. sagvd and acp-compute serve it at
// health.listen_address; acp-bootstrap has a listener of its own.
//
// The three endpoints are the contract:
//
//   - GET /healthz — 200 "ok\n" while the process is alive, 503 from the
//     moment it begins to shut down. A cluster orchestrator decides by
//     it whether to restart a pod.
//   - GET /readyz — 200 "ready\n" once the daemon is ready: sagvd when
//     its Return Path listener is bound, acp-compute when its first job
//     has ended well. 503 until then and after MarkDown. It holds
//     traffic off a daemon that is still coming up.
//   - GET /metrics — Prometheus text-format exposition, backed by a
//     Registry of internal/observability/metrics.
//
// State is two atomic flags, live and ready. The daemon's main loop sets
// them, and the HTTP handlers only read them:
//
//   - live starts true and goes false only in MarkDown().
//   - ready starts false and goes true only in MarkReady().
//   - MarkDown clears both.
//
// Only the programs under cmd make a Server.
package health
