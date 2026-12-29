// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package returnpath defines the CandidateOutput: what the compute worker
// hands back to the authority over the Return Path.
//
// A CandidateOutput is a proposal, neither validated nor released. The
// authority holds it to the job it issued and runs the validation
// (internal/validation/service) over it, and releases nothing before that has
// passed.
//
// The Return Path crosses the authority's boundary, so each side has a half of
// its own: package client runs in cmd/acp-compute, package server in
// cmd/sagvd, and package transport is the wire between them. The shape they
// share stands here (ADR 0013, ADR 0014).
package returnpath
