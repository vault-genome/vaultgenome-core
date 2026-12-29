// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package time provides vault-internal monotonic-clock helpers and the
// wall-clock projection used when persisting timestamps in contracts.
//
// Code reads the time through a Clock and not from the standard library,
// so that a test can set it. A reading has a wall-clock and a monotonic
// part. Two readings in one process are compared by the monotonic part:
// whoever sets the host's clock, through NTP or otherwise, does not
// change the order of the readings nor how long a TTL lasts.
//
// What a contract carries (CreatedAt, IssuedAt, OccurredAt, DecidedAt,
// ValidatedAt) is the wall-clock part of the reading taken when the
// object was made.
package time
