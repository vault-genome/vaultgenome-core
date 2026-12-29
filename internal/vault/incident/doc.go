// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package incident ends the session of an answer that failed validation, on
// the record: first the event INCIDENT_DETECTED, then the session's
// invalidation, then INCIDENT_TERMINATED (R-15, docs/doctrine/README.md).
// internal/vault/orchestration ends a refused job so.
//
// Nothing is done before INCIDENT_DETECTED is on the log. A session that
// cannot be invalidated does not stop what follows: its code is in
// INCIDENT_TERMINATED, and the operator has to treat the session as
// compromised. Where the log refuses INCIDENT_TERMINATED, what was done stays
// done, and INCIDENT_DETECTED stands on the log without its counterpart.
package incident
