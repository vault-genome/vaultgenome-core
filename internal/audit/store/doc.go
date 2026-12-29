// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package store persists AuditEvent records. It is an append-only store;
// deletion is not a supported operation, whatever the age of a record.
//
// No decision is taken without its record: where the store cannot be written,
// the decision the event describes is not taken. What protects a stored event
// is the hash chain above the store (internal/audit/chain), which shows an
// edit.
//
// The events are kept in bbolt (R-5, docs/doctrine/README.md). A log is one
// file or a row of segments, the closed ones moved into an archive directory
// and opened there for reading only (ADR 0027).
package store
