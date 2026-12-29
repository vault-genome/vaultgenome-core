// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package ids defines the typed identifier aliases used across the
// canonical contracts. They are string-based typed aliases so the Go type
// system catches wrong-id-in-wrong-slot bugs at compile time. A SessionID
// cannot be assigned to a ManifestID slot by accident.
//
// Every object of a flow names the others by ID, and a check that
// compares the wrong two would pass what it must refuse: an operational
// check holds a manifest's SessionID to the session's. With a type for
// each kind of ID the compiler finds such a mistake.
//
// All typed IDs share one representation, string, and are NOT assignable
// to each other. A conversion needs an explicit cast.
//
// A type says nothing of an ID's form. An ID that comes off the wire is
// held to CheckWire, and a contract may ask for more in its Validate().
package ids
